// Command workspace-attestation serves health, public attestation documents and the
// measured owner's sessions. As "bunker -- COMMAND" it makes another image a Bunker.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	sessionKeyPath = "/run/tinfoil/keys/owner-session/private_key.pem"
	sandboxUser    = "sandbox"
	systemdMarker  = "/run/systemd/system"
	ownerSocket    = "/run/workspace/owner.sock"
	// workspaceDisk is where a Bunker mounts its workspace volume.
	workspaceDisk   = "/mnt/disk"
	memberKeysPath  = workspaceDisk + "/member_keys"
	endorsementPath = workspaceDisk + "/endorsement"
	unlockPath      = "/usr/local/bin/workspace-unlock"
	ownerKeysPath   = "/run/workspace/authorized_keys"
	bootstrapConfig = "/run/workspace/perimeter-bootstrap.conf"
)

// listeners are where the service answers: public through the shim, route through the
// Perimeter, and socket, when set, for root's local owner calls.
type listeners struct{ public, route, socket string }

var imageListeners = listeners{public: ":8080", route: "127.0.0.1:8443", socket: ownerSocket}

// helpers are the commands this binary also answers as, by name.
var helpers = map[string]func(args []string) error{
	"workspace-unlock": unlockMain,
	"workspace-keys":   keysMain,
}

func main() {
	var err error
	name := filepath.Base(os.Args[0])
	switch helper := helpers[name]; {
	case helper != nil:
		log.SetFlags(0)
		log.SetPrefix(name + ": ")
		err = helper(os.Args[1:])
	case len(os.Args) > 1 && os.Args[1] == "--":
		err = dropIn(os.Args[2:])
	default:
		err = run()
	}
	if err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	owner, err := ownerAPI()
	if err != nil {
		return err
	}
	return serve(ctx, owner, imageListeners)
}

// serve answers health, attestation and, when measured, the owner's sessions until ctx ends.
func serve(ctx context.Context, owner *ownerServer, at listeners) error {
	local := attestationClient("/tinfoil/attestation.sock")
	defer local.CloseIdleConnections()
	routeServer := &http.Server{
		Addr: at.route, Handler: routeHandler(local, owner),
		ReadHeaderTimeout: 10 * time.Second,
	}
	defer routeServer.Close()
	server := &http.Server{
		Addr:              at.public,
		Handler:           healthHandler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	if os.Getenv("NO_MONITOR") == "1" {
		server.Handler = routeServer.Handler
	}
	defer server.Close()
	socketServer := &http.Server{ReadHeaderTimeout: 10 * time.Second}
	defer socketServer.Close()
	served := make(chan error, 3)
	if owner != nil && at.socket != "" {
		socketServer.Handler = http.HandlerFunc(owner.serveLocal)
		os.Remove(at.socket)
		socket, err := net.Listen("unix", at.socket)
		if err != nil {
			return err
		}
		// Owners reach this socket through SSH's forwarding, as the sandbox user.
		if err := errors.Join(os.Chown(at.socket, -1, owner.workspace.gid), os.Chmod(at.socket, 0o660)); err != nil {
			return err
		}
		// The pre-unlock daemon can close after systemd's has replaced the socket.
		socket.(*net.UnixListener).SetUnlinkOnClose(false)
		go func() { served <- socketServer.Serve(socket) }()
	}
	go func() { served <- server.ListenAndServe() }()
	go func() { served <- routeServer.ListenAndServe() }()
	log.Print("workspace attestation service listening")
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	// Draining lets a request admitted before the systemd handoff reply.
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return errors.Join(server.Shutdown(shutdown), routeServer.Shutdown(shutdown), socketServer.Shutdown(shutdown))
}

func healthHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

// ownerAPI serves the measured owner, or nothing when the launch measured no owner.
func ownerAPI() (*ownerServer, error) {
	if os.Getenv("SANDBOX_OWNER_PUBLIC_KEY") == "" {
		log.Print("no SANDBOX_OWNER_PUBLIC_KEY is measured; the owner API is disabled")
		return nil, nil
	}
	uid, gid, err := sandboxAccount()
	if err != nil {
		return nil, err
	}
	systemd := func() bool { _, err := os.Stat(systemdMarker); return err == nil }
	return measuredOwner(&workspace{perimeter: "/run/perimeter", uid: uid, gid: gid, mount: workspaceDisk,
		memberKeys: memberKeysPath, endorsement: endorsementPath,
		network: func(ctx context.Context) error {
			if !systemd() {
				return nil
			}
			return exec.CommandContext(ctx, "systemctl", "restart", "perimeter-network.service").Run()
		}},
		&shells{
			command: func() *exec.Cmd { return exec.Command("/usr/sbin/runuser", "-l", sandboxUser) },
			ready: func() error {
				if !systemd() {
					return errWorkspaceLocked
				}
				return nil
			}})
}

// sandboxAccount is the user owners and members log in as.
func sandboxAccount() (uid, gid int, err error) {
	account, err := user.Lookup(sandboxUser)
	if err != nil {
		return 0, 0, err
	}
	uid, uidErr := strconv.Atoi(account.Uid)
	gid, gidErr := strconv.Atoi(account.Gid)
	return uid, gid, errors.Join(uidErr, gidErr)
}

// measuredOwner serves the owner key and instance the launch measured, over w and sh.
func measuredOwner(w *workspace, sh *shells) (*ownerServer, error) {
	key, instance, err := measured()
	if err != nil {
		return nil, err
	}
	sessionKey, err := LoadKey(sessionKeyPath)
	if err != nil {
		return nil, err
	}
	w.instance = instance
	return &ownerServer{key: key, sessionKey: sessionKey, instance: instance, workspace: w, shells: sh}, nil
}

// measured is the owner key and instance the launch measured.
func measured() (ssh.PublicKey, string, error) {
	key, err := parseOwnerKey(os.Getenv("SANDBOX_OWNER_PUBLIC_KEY"))
	if err != nil {
		return nil, "", err
	}
	instance := os.Getenv("SANDBOX_INSTANCE_ID")
	if !instancePattern.MatchString(instance) {
		return nil, "", errors.New("SANDBOX_INSTANCE_ID must be a lowercase UUID")
	}
	return key, instance, nil
}

// keysMain is workspace-keys: before sshd starts, it lets only the measured owner log in and
// names this instance for the Perimeter's bootstrap route.
func keysMain([]string) error {
	key, instance, err := measured()
	if err != nil {
		return err
	}
	return errors.Join(
		os.WriteFile(ownerKeysPath, []byte(authorizedKey(key)+"\n"), 0o644),
		os.WriteFile(bootstrapConfig, []byte("User "+publisherUser+instance+"\n"), 0o644))
}

// unlockMain is workspace-unlock, which the CLI runs over SSH as the sandbox user: it sends the
// key on stdin to the volume worker, initializing a blank volume when asked, or with --status
// reports whether the workspace is unlocked.
func unlockMain(args []string) error {
	initialize, status := slices.Equal(args, []string{"--initialize"}), slices.Equal(args, []string{"--status"})
	if len(args) > 0 && !initialize && !status {
		return errors.New("usage: workspace-unlock [--initialize | --status] < key")
	}
	if os.Geteuid() != 0 {
		return syscall.Exec("/usr/bin/sudo", append([]string{"sudo", "-n", "--", unlockPath}, args...), os.Environ())
	}
	if status {
		fmt.Println(volumeState(workspaceDisk))
		return nil
	}
	key, err := io.ReadAll(os.Stdin)
	defer clear(key)
	if err != nil {
		return err
	}
	return unlockVolume(context.Background(), workspaceDisk, key, initialize)
}
