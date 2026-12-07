// Command workspace-attestation serves health, public attestation documents and the
// measured owner's sessions. As "bunker -- COMMAND" it makes another image a Bunker.
package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

const (
	sessionKeyPath = "/run/tinfoil/keys/owner-session/private_key.pem"
	sandboxUser    = "sandbox"
	systemdMarker  = "/run/systemd/system"
	ownerSocket    = "/run/workspace/owner.sock"
)

// listeners are where the service answers: public through the shim, route through the
// Perimeter, and socket, when set, for root's local owner calls.
type listeners struct{ public, route, socket string }

var imageListeners = listeners{public: ":8080", route: "127.0.0.1:8443", socket: ownerSocket}

func main() {
	var err error
	switch {
	case filepath.Base(os.Args[0]) == unlockCommand:
		log.SetFlags(0)
		log.SetPrefix(unlockCommand + ": ")
		err = unlockMain(os.Args[1:])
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
	account, err := user.Lookup(sandboxUser)
	if err != nil {
		return nil, err
	}
	uid, uidErr := strconv.Atoi(account.Uid)
	gid, gidErr := strconv.Atoi(account.Gid)
	if err := errors.Join(uidErr, gidErr); err != nil {
		return nil, err
	}
	systemd := func() bool { _, err := os.Stat(systemdMarker); return err == nil }
	return measuredOwner(&workspace{perimeter: "/run/perimeter", uid: uid, gid: gid, unlock: "/usr/local/bin/workspace-unlock",
		memberKeys: "/mnt/disk/member_keys", endorsement: "/mnt/disk/endorsement",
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

// measuredOwner serves the owner key and instance the launch measured, over w and sh.
func measuredOwner(w *workspace, sh *shells) (*ownerServer, error) {
	key, err := parseOwnerKey(os.Getenv("SANDBOX_OWNER_PUBLIC_KEY"))
	if err != nil {
		return nil, err
	}
	instance := os.Getenv("SANDBOX_INSTANCE_ID")
	if !instancePattern.MatchString(instance) {
		return nil, errors.New("SANDBOX_INSTANCE_ID must be a lowercase UUID")
	}
	sessionKey, err := LoadKey(sessionKeyPath)
	if err != nil {
		return nil, err
	}
	w.instance = instance
	return &ownerServer{key: key, sessionKey: sessionKey, instance: instance, workspace: w, shells: sh}, nil
}
