package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	dropInState  = "/run/bunker"
	dropInBundle = dropInState + "/ca-certificates.crt"

	unlockPoll = 200 * time.Millisecond

	hostKeyPath      = "/run/tinfoil/keys/host-ssh/private_key.pem"
	perimeterAddress = "10.254.0.1:22"
	perimeterUser    = "perimeter"
	publisherUser    = "sandbox-v2:"
	perimeterAPI     = "agent.perimeter:80"
	maxListingBytes  = 16 << 20
	// publishedRoute is where the Perimeter reaches the owner endpoint, as in perimeter-reverse.conf.
	publishedRoute = "127.0.0.1:443"
	// sshRoute is where the image's sshd answers and the Perimeter reaches it.
	sshRoute      = "127.0.0.1:22"
	sshdPath      = "/usr/sbin/sshd"
	singBoxPath   = "/tinfoil/sing-box"
	singBoxConfig = dropInState + "/sing-box.json"
	// perimeterDNS is sing-box's resolver on its TUN, which keeps DNS inside the Perimeter.
	perimeterDNS = "nameserver 100.127.255.2\noptions timeout:1 attempts:2\n"
	resolvConf   = "/etc/resolv.conf"
	// sshdRuntime is Debian's privilege separation directory, which the tmpfs on /run hides.
	sshdRuntime = "/run/sshd"

	connectTimeout    = 10 * time.Second
	keepAliveInterval = 15 * time.Second
	retryDelay        = 2 * time.Second
)

var (
	dropInListeners = listeners{public: ":18080", route: "127.0.0.1:18443", socket: ownerSocket}
	// published maps each route the Perimeter reaches to where this container serves it.
	published = map[string]string{publishedRoute: dropInListeners.route, sshRoute: sshRoute}
	// The CA bundles of common distributions; the first found is extended with the Perimeter's CA.
	systemBundles    = []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"}
	caVariables      = []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO"}
	forwardedSignals = []os.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2}
)

// dropIn makes this container a Bunker around command. It serves the owner, runs the image's
// sshd as the full image does, and publishes both through the Perimeter, then starts command
// once the owner unlocks the workspace, with the Perimeter as its way out.
func dropIn(command []string) error {
	if len(command) == 0 {
		return errors.New("usage: bunker -- COMMAND [ARG...]")
	}
	perimeter := os.Getenv("NO_MONITOR") != "1"
	out := newEgress()
	env := os.Environ()
	started := make(chan struct{})
	uid, gid, err := sandboxAccount()
	if err != nil {
		return err
	}
	w := &workspace{perimeter: dropInState, uid: uid, gid: gid, mount: workspaceDisk,
		memberKeys: memberKeysPath, endorsement: endorsementPath,
		network: func(context.Context) error { out.restart(); return nil }}
	owner, err := measuredOwner(w, &shells{
		command: func() *exec.Cmd { return loginShell(env) },
		ready: func() error {
			select {
			case <-started:
				return nil
			default:
				return errWorkspaceLocked
			}
		}})
	if err != nil {
		return err
	}
	if err := errors.Join(os.MkdirAll(filepath.Dir(ownerKeysPath), 0o711), os.MkdirAll(sshdRuntime, 0o755)); err != nil {
		return err
	}
	if err := os.WriteFile(ownerKeysPath, []byte(authorizedKey(owner.key)+"\n"), 0o644); err != nil {
		return err
	}
	sshd := exec.Command(sshdPath, "-D", "-e", "-o", "HostKey="+hostKeyPath, "-o", "AllowUsers="+sandboxUser,
		"-o", "AuthorizedKeysFile="+ownerKeysPath+" "+memberKeysPath, "-o", "AuthenticationMethods=publickey")
	if perimeter {
		sshd.Args = append(sshd.Args, "-o", "SetEnv="+strings.Join(egressEnv(), " "))
	}
	sshd.Stderr = os.Stderr
	if err := sshd.Start(); err != nil {
		return err
	}
	served := make(chan error, 2)
	go func() { served <- serve(context.Background(), owner, dropInListeners) }()
	go func() { sshd.Wait(); served <- errors.New("sshd exited") }()
	if perimeter {
		go publish(owner.instance)
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, forwardedSignals...)
	ticker := time.NewTicker(unlockPoll)
	for !mounted(workspaceDisk) {
		select {
		case <-ticker.C:
		case <-signals:
			return nil
		case err := <-served:
			return err
		}
	}
	ticker.Stop()
	if perimeter {
		if err := os.WriteFile(resolvConf, []byte(perimeterDNS), 0o644); err != nil {
			return err
		}
		go out.run(w)
		// The command starts with the Perimeter's CA when the first connection gets it.
		select {
		case <-out.first:
		case <-signals:
			return nil
		}
		env = append(env, egressEnv()...)
	}
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.Env = os.Stdin, os.Stdout, os.Stderr, env
	if err := cmd.Start(); err != nil {
		return err
	}
	close(started)
	go func() {
		for s := range signals {
			cmd.Process.Signal(s)
		}
	}()
	if err := cmd.Wait(); err != nil && !errors.As(err, new(*exec.ExitError)) {
		return err
	}
	if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		os.Exit(128 + int(status.Signal()))
	}
	os.Exit(cmd.ProcessState.ExitCode())
	return nil
}

func egressEnv() []string {
	var env []string
	for _, name := range caVariables {
		env = append(env, name+"="+dropInBundle)
	}
	return env
}

// singBoxTemplate routes as the full image's perimeter network does, but over SSH from sing-box
// itself. It takes the Perimeter's host, port and user, the identity file and the pinned host key.
// Connections to the Perimeter and to the shim's network stay off the TUN.
const singBoxTemplate = `{
  "log": {"level": "warn"},
  "dns": {
    "servers": [{"type": "hosts", "tag": "hosts"}, {"type": "fakeip", "tag": "fakeip", "inet4_range": "198.18.0.0/15"}],
    "rules": [{"query_type": ["A"], "server": "fakeip"}, {"action": "predefined", "rcode": "NOERROR"}]
  },
  "inbounds": [{"type": "tun", "interface_name": "perimeter0", "address": ["100.127.255.1/30"],
    "auto_route": true, "route_exclude_address": ["%[1]s/32", "172.31.255.0/30"]}],
  "outbounds": [{"type": "ssh", "tag": "perimeter", "server": %[1]q, "server_port": %[2]s, "user": %[3]q,
    "private_key_path": %[4]q, "host_key": [%[5]q]}],
  "route": {
    "rules": [{"network": "icmp", "action": "reject"}, {"action": "sniff"},
      {"protocol": "dns", "action": "hijack-dns"}, {"network": "udp", "action": "reject"}],
    "final": "perimeter"
  }
}`

// loginShell runs the user's shell from /etc/passwd as a login shell in its home, or else /bin/sh in /.
func loginShell(env []string) *exec.Cmd {
	shell, home := "/bin/sh", "/"
	if data, err := os.ReadFile("/etc/passwd"); err == nil {
		uid := strconv.Itoa(os.Getuid())
		for line := range strings.SplitSeq(string(data), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) != 7 || fields[2] != uid {
				continue
			}
			if info, err := os.Stat(fields[5]); err == nil && info.IsDir() {
				home = fields[5]
			}
			if fields[6] != "" {
				shell = fields[6]
			}
			break
		}
	}
	return &exec.Cmd{Path: shell, Args: []string{"-" + filepath.Base(shell)}, Dir: home, Env: append(slices.Clip(env), "SHELL="+shell)}
}

// publish keeps the owner's route open through the Perimeter, which names it by this boot's
// attested host key and announced instance.
func publish(instance string) {
	for {
		log.Printf("perimeter route: %v", publishOnce(instance))
		time.Sleep(retryDelay)
	}
}

func publishOnce(instance string) error {
	data, err := os.ReadFile(hostKeyPath)
	if err != nil {
		return err
	}
	signer, err := ssh.ParsePrivateKey(data)
	clear(data)
	if err != nil {
		return err
	}
	// Owners verify this Bunker end to end, so the route does not pin the Perimeter.
	client, err := dialPerimeter(&ssh.ClientConfig{User: publisherUser + instance,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	if err != nil {
		return err
	}
	defer client.Close()
	failed := make(chan error, len(published))
	for route, target := range published {
		listener, err := client.Listen("tcp", route)
		if err != nil {
			return err
		}
		go func() { failed <- forward(listener, target) }()
	}
	return <-failed
}

// forward serves each connection the Perimeter opens on listener from target.
func forward(listener net.Listener, target string) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go func() {
			local, err := net.DialTimeout("tcp", target, connectTimeout)
			if err != nil {
				conn.Close()
				return
			}
			splice(conn, local)
		}()
	}
}

// egress routes every connection through the Perimeter by hostname: sing-box answers DNS with
// placeholder addresses on its TUN and opens each connection over SSH by the name they stand for.
type egress struct {
	mu  sync.Mutex
	cmd *exec.Cmd
	// first closes once the command can start: the Perimeter's CA is trusted, or sing-box stopped.
	first chan struct{}
	once  sync.Once
}

func newEgress() *egress {
	return &egress{first: make(chan struct{})}
}

// run keeps sing-box running, again after it stops or the owner re-enrolls.
func (e *egress) run(w *workspace) {
	for {
		err := e.serve(w)
		e.once.Do(func() { close(e.first) })
		log.Printf("perimeter egress: %v", err)
		time.Sleep(retryDelay)
	}
}

// serve runs sing-box as the enrolled identity, pinning the Perimeter, until it stops.
func (e *egress) serve(w *workspace) error {
	pin, err := os.ReadFile(filepath.Join(w.perimeter, perimeterPinFile))
	if err != nil {
		return err
	}
	host, port, _ := net.SplitHostPort(perimeterAddress)
	hostKey := strings.TrimSpace(strings.TrimPrefix(string(pin), perimeterPinHost))
	config := fmt.Sprintf(singBoxTemplate, host, port, perimeterUser, filepath.Join(w.perimeter, agentIdentityFile), hostKey)
	if err := os.WriteFile(singBoxConfig, []byte(config), 0o600); err != nil {
		return err
	}
	cmd := exec.Command(singBoxPath, "run", "-c", singBoxConfig)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	e.mu.Lock()
	e.cmd = cmd
	e.mu.Unlock()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	for err := trustPerimeter(); err != nil; err = trustPerimeter() {
		log.Printf("perimeter CA: %v", err)
		select {
		case err := <-exited:
			return err
		case <-time.After(retryDelay):
		}
	}
	e.once.Do(func() { close(e.first) })
	return fmt.Errorf("sing-box stopped: %v", <-exited)
}

// restart reconnects with a newly enrolled identity or Perimeter pin.
func (e *egress) restart() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cmd != nil {
		e.cmd.Process.Signal(syscall.SIGTERM)
	}
}

// trustPerimeter writes the system's CA bundle with the Perimeter's CA, which signs the
// connections the Perimeter terminates to add credentials.
func trustPerimeter() error {
	api := &http.Client{Timeout: connectTimeout}
	response, err := api.Get("http://" + perimeterAPI + "/connections")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var listing struct {
		CA string `json:"ca"`
	}
	err = json.NewDecoder(io.LimitReader(response.Body, maxListingBytes)).Decode(&listing)
	if err != nil || response.StatusCode != http.StatusOK || !x509.NewCertPool().AppendCertsFromPEM([]byte(listing.CA)) {
		return fmt.Errorf("invalid connection list from the Perimeter (HTTP %d)", response.StatusCode)
	}
	var bundle []byte
	for _, path := range systemBundles {
		if bundle, err = os.ReadFile(path); err == nil {
			break
		}
	}
	bundle = append(append(bundle, '\n'), listing.CA...)
	temporary := dropInBundle + ".tmp"
	if err := os.WriteFile(temporary, bundle, 0o644); err != nil {
		return err
	}
	return os.Rename(temporary, dropInBundle)
}

// dialPerimeter connects through the CVM's alias for the Perimeter, bounding the handshake too.
func dialPerimeter(config *ssh.ClientConfig) (*ssh.Client, error) {
	conn, err := net.DialTimeout("tcp", perimeterAddress, connectTimeout)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(connectTimeout))
	c, channels, requests, err := ssh.NewClientConn(conn, perimeterAddress, config)
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	client := ssh.NewClient(c, channels, requests)
	go keepAlive(client)
	return client, nil
}

// keepAlive closes client once the Perimeter stops answering, as ServerAliveInterval does in OpenSSH.
func keepAlive(client *ssh.Client) {
	for {
		time.Sleep(keepAliveInterval)
		answered := make(chan error, 1)
		go func() {
			_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
			answered <- err
		}()
		select {
		case err := <-answered:
			if err == nil {
				continue
			}
		case <-time.After(keepAliveInterval):
		}
		client.Close()
		return
	}
}

// splice copies between a and b until either side ends, then closes both.
func splice(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); done <- struct{}{} }()
	go func() { io.Copy(b, a); done <- struct{}{} }()
	<-done
	a.Close()
	b.Close()
}
