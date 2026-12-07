package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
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
	// dropInDisk is where a drop-in Bunker mounts its workspace volume.
	dropInDisk   = "/workspace"
	dropInState  = "/run/bunker"
	dropInBundle = dropInState + "/ca-certificates.crt"

	unlockCommand  = "workspace-unlock"
	volumeControl  = "/run/tinfoil/volumes/workspace/control.sock"
	volumeFormat   = 0x02
	maxVolumeReply = 256
	unlockPoll     = 200 * time.Millisecond

	hostKeyPath      = "/run/tinfoil/keys/host-ssh/private_key.pem"
	perimeterAddress = "10.254.0.1:22"
	perimeterUser    = "perimeter"
	publisherUser    = "sandbox-v2:"
	perimeterAPI     = "agent.perimeter:80"
	maxListingBytes  = 16 << 20
	// publishedRoute is where the Perimeter reaches the owner endpoint, as in perimeter-reverse.conf.
	publishedRoute = "127.0.0.1:443"
	egressProxy    = "127.0.0.1:13128"

	connectTimeout    = 10 * time.Second
	headerTimeout     = 10 * time.Second
	keepAliveInterval = 15 * time.Second
	retryDelay        = 2 * time.Second
)

var (
	dropInListeners = listeners{public: ":18080", route: "127.0.0.1:18443"}
	// The CA bundles of common distributions; the first found is extended with the Perimeter's CA.
	systemBundles    = []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"}
	caVariables      = []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO"}
	proxyVariables   = []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"}
	forwardedSignals = []os.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2}
)

// dropIn makes this container a Bunker around command. It serves the owner and publishes
// that route through the Perimeter, then starts command once the owner unlocks the workspace,
// with the Perimeter as its way out.
func dropIn(command []string) error {
	if len(command) == 0 {
		return errors.New("usage: bunker -- COMMAND [ARG...]")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	perimeter := os.Getenv("NO_MONITOR") != "1"
	out := newEgress()
	env := os.Environ()
	started := make(chan struct{})
	w := &workspace{perimeter: dropInState, uid: os.Getuid(), gid: os.Getgid(),
		unlock:     filepath.Join(filepath.Dir(self), unlockCommand),
		memberKeys: dropInDisk + "/.bunker-members", endorsement: dropInDisk + "/.bunker-endorsement",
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
	served := make(chan error, 1)
	go func() { served <- serve(context.Background(), owner, dropInListeners) }()
	if perimeter {
		go publish(owner.instance)
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, forwardedSignals...)
	ticker := time.NewTicker(unlockPoll)
	for !mounted(dropInDisk) {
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
		listener, err := net.Listen("tcp", egressProxy)
		if err != nil {
			return err
		}
		go (&http.Server{Handler: out, ReadHeaderTimeout: headerTimeout}).Serve(listener)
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
	for _, name := range proxyVariables {
		env = append(env, name+"=http://"+egressProxy)
	}
	for _, name := range caVariables {
		env = append(env, name+"="+dropInBundle)
	}
	return append(env, "NO_PROXY=localhost,127.0.0.1", "no_proxy=localhost,127.0.0.1")
}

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

// unlockMain is workspace-unlock: it sends the key on stdin to the CVM's volume worker,
// initializing a blank volume when asked, or with --status reports whether it is unlocked.
func unlockMain(args []string) error {
	switch {
	case slices.Equal(args, []string{"--status"}):
		if mounted(dropInDisk) {
			fmt.Println("unlocked")
		} else {
			fmt.Println("locked")
		}
		return nil
	case len(args) > 0 && !slices.Equal(args, []string{"--initialize"}):
		return errors.New("usage: workspace-unlock [--initialize | --status] < key")
	}
	key, err := io.ReadAll(os.Stdin)
	defer clear(key)
	if err != nil {
		return err
	}
	operation := byte('u')
	if len(args) > 0 {
		operation = 'i'
	}
	// The worker formats only a blank volume; it rejects initializing any other.
	status, err := askVolume(operation, key)
	if err == nil && operation == 'i' && status == "rejected" {
		status, err = askVolume('u', key)
	}
	// A previous request may have opened the disk before its reply was lost.
	if (err != nil || status == "") && mounted(dropInDisk) {
		return nil
	}
	if err == nil && status != "ok" {
		err = fmt.Errorf("volume worker answered %q", status)
	}
	return err
}

func askVolume(operation byte, key []byte) (string, error) {
	conn, err := net.DialTimeout("unixpacket", volumeControl, connectTimeout)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if _, err := conn.Write(append([]byte{volumeFormat, operation}, key...)); err != nil {
		return "", err
	}
	// Formatting can take minutes.
	reply := make([]byte, maxVolumeReply)
	n, err := conn.Read(reply)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return string(reply[:n]), err
}

// mounted reports whether disk is the unlocked volume, which the worker mounts as writable ext4.
func mounted(disk string) bool {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		mount, source, _ := strings.Cut(line, " - ")
		fields, filesystem := strings.Fields(mount), strings.Fields(source)
		if len(fields) >= 6 && len(filesystem) > 0 && fields[4] == disk && filesystem[0] == "ext4" &&
			slices.Contains(strings.Split(fields[5], ","), "rw") {
			return true
		}
	}
	return false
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
	listener, err := client.Listen("tcp", publishedRoute)
	if err != nil {
		return err
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go func() {
			local, err := net.DialTimeout("tcp", dropInListeners.route, connectTimeout)
			if err != nil {
				conn.Close()
				return
			}
			splice(conn, local)
		}()
	}
}

// egress carries connections through the Perimeter as the identity the owner enrolled.
type egress struct {
	mu      sync.Mutex
	client  *ssh.Client
	forward *httputil.ReverseProxy
	// first closes after the first connection attempt.
	first chan struct{}
	once  sync.Once
}

func newEgress() *egress {
	e := &egress{first: make(chan struct{})}
	e.forward = &httputil.ReverseProxy{Rewrite: func(*httputil.ProxyRequest) {}, Transport: &http.Transport{DialContext: e.dial}}
	return e
}

// run keeps one connection to the Perimeter, again after it drops or the owner re-enrolls.
func (e *egress) run(w *workspace) {
	for {
		client, err := e.connect(w)
		e.once.Do(func() { close(e.first) })
		if err == nil {
			err = client.Wait()
		}
		log.Printf("perimeter egress: %v", err)
		time.Sleep(retryDelay)
	}
}

func (e *egress) connect(w *workspace) (*ssh.Client, error) {
	signer, err := w.identity()
	if err == nil && signer == nil {
		err = errors.New("no Perimeter identity is enrolled")
	}
	if err != nil {
		return nil, err
	}
	pin, err := os.ReadFile(filepath.Join(w.perimeter, perimeterPinFile))
	if err != nil {
		return nil, err
	}
	host, _, _, _, err := ssh.ParseAuthorizedKey(bytes.TrimPrefix(pin, []byte(perimeterPinHost)))
	if err != nil {
		return nil, err
	}
	client, err := dialPerimeter(&ssh.ClientConfig{User: perimeterUser,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.FixedHostKey(host)})
	if err != nil {
		return nil, err
	}
	if err := trustPerimeter(client); err != nil {
		client.Close()
		return nil, err
	}
	e.mu.Lock()
	e.client = client
	e.mu.Unlock()
	return client, nil
}

// restart reconnects with a newly enrolled identity or Perimeter pin.
func (e *egress) restart() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.client != nil {
		e.client.Close()
	}
}

// dial opens a connection through the Perimeter by hostname, which its policy and connectors match.
func (e *egress) dial(ctx context.Context, _, address string) (net.Conn, error) {
	e.mu.Lock()
	client := e.client
	e.mu.Unlock()
	if client == nil {
		return nil, errors.New("not connected to the Perimeter")
	}
	return client.DialContext(ctx, "tcp", address)
}

// ServeHTTP proxies one request, or with CONNECT one connection, through the Perimeter.
func (e *egress) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		e.forward.ServeHTTP(w, r)
		return
	}
	upstream, err := e.dial(r.Context(), "tcp", r.Host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	conn, buffered, err := http.NewResponseController(w).Hijack()
	if err == nil {
		_, err = conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	}
	if n := buffered.Reader.Buffered(); err == nil && n > 0 {
		early, _ := buffered.Reader.Peek(n)
		_, err = upstream.Write(early)
	}
	if err != nil {
		upstream.Close()
		if conn != nil {
			conn.Close()
		}
		return
	}
	splice(conn, upstream)
}

// trustPerimeter writes the system's CA bundle with the Perimeter's CA, which signs the
// connections the Perimeter terminates to add credentials.
func trustPerimeter(client *ssh.Client) error {
	api := &http.Client{Timeout: connectTimeout, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			return client.DialContext(ctx, "tcp", address)
		}}}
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
