// Command workspace-attestation serves health, public attestation documents and the
// measured owner's sessions.
package main

import (
	"context"
	"errors"
	"flag"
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
	"golang.org/x/sys/unix"
)

const (
	sessionKeyPath = "/run/tinfoil/keys/owner-session/private_key.pem"
	sandboxUser    = "sandbox"
	systemdMarker  = "/run/systemd/system"
	ownerSocket    = "/run/workspace/owner.sock"
	// workspaceDisk is where a Bunker mounts its workspace volume.
	workspaceDisk   = "/mnt/disk"
	unlockPath      = "/usr/local/bin/workspace-unlock"
	ownerKeysPath   = "/run/workspace/authorized_keys"
	bootstrapConfig = "/run/workspace/perimeter-bootstrap.conf"
	publisherUser   = "sandbox-v2:"
	// perimeterState holds the enrolled Perimeter identity and Perimeter pin.
	perimeterState = "/run/perimeter"
)

// helpers are the commands this binary also answers as, by name.
var helpers = map[string]func(args []string) error{
	"workspace-unlock":  unlockMain,
	"workspace-keys":    keysMain,
	"perimeter-network": networkMain,
}

func main() {
	var err error
	name := filepath.Base(os.Args[0])
	if helper := helpers[name]; helper != nil {
		log.SetFlags(0)
		log.SetPrefix(name + ": ")
		err = helper(os.Args[1:])
	} else {
		err = run()
	}
	if err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	local := attestationClient("/tinfoil/attestation.sock")
	defer local.CloseIdleConnections()
	owner, err := ownerAPI()
	if err != nil {
		return err
	}
	routeServer := &http.Server{
		Addr: "127.0.0.1:8443", Handler: routeHandler(local, owner),
		ReadHeaderTimeout: 10 * time.Second,
	}
	defer routeServer.Close()
	server := &http.Server{
		Addr:              ":8080",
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
	if owner != nil {
		socketServer.Handler = http.HandlerFunc(owner.serveLocal)
		os.Remove(ownerSocket)
		socket, err := net.Listen("unix", ownerSocket)
		if err != nil {
			return err
		}
		// Owners reach this socket through SSH's forwarding, as the sandbox user.
		if err := errors.Join(os.Chown(ownerSocket, -1, owner.workspace.gid), os.Chmod(ownerSocket, 0o660)); err != nil {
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
	key, instance, err := measured()
	if err != nil {
		return nil, err
	}
	sessionKey, err := LoadKey(sessionKeyPath)
	if err != nil {
		return nil, err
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
	owner := &ownerServer{key: key, sessionKey: sessionKey, instance: instance,
		workspace: &workspace{instance: instance, perimeter: perimeterState, uid: uid, gid: gid, mount: workspaceDisk,
			memberKeys: "/mnt/disk/member_keys", endorsement: "/mnt/disk/endorsement",
			network: func(ctx context.Context) error {
				if !systemd() {
					return nil
				}
				return exec.CommandContext(ctx, "systemctl", "restart", "perimeter-network.service").Run()
			}},
		shells: &shells{
			command: func() *exec.Cmd { return exec.Command("/usr/sbin/runuser", "-l", sandboxUser) },
			ready: func() error {
				if !systemd() {
					return errWorkspaceLocked
				}
				return nil
			}}}
	return owner, nil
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
// key on stdin to a volume worker, initializing a blank volume when asked, or with --status
// reports whether the workspace is unlocked. --legacy sends the key file of a volume from an
// older image. --slot names the volume, by default workspace, or legacy with --legacy, and
// --mount binds it at one more path.
func unlockMain(args []string) error {
	flags := flag.NewFlagSet("", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	initialize, status, legacy := flags.Bool("initialize", false, ""), flags.Bool("status", false, ""), flags.Bool("legacy", false, "")
	slot, mount := flags.String("slot", "", ""), flags.String("mount", "", "")
	if flags.Parse(args) != nil || flags.NArg() > 0 || *status && flags.NFlag() > 1 || *initialize && *legacy {
		return errors.New("usage: workspace-unlock [--status | [--initialize | --legacy] [--slot NAME] [--mount PATH] < key]")
	}
	if os.Geteuid() != 0 {
		return syscall.Exec("/usr/bin/sudo", append([]string{"sudo", "-n", "--", unlockPath}, args...), os.Environ())
	}
	if *status {
		fmt.Println(volumeState(workspaceDisk))
		return nil
	}
	if *slot == "" {
		*slot = workspaceSlot
		if *legacy {
			*slot = legacySlot
		}
	}
	key, err := io.ReadAll(os.Stdin)
	defer clear(key)
	if err != nil {
		return err
	}
	err = unlockVolume(context.Background(), *slot, key, *initialize, *legacy)
	mounts := volumeMounts(*slot)
	// A previous request may have opened the volume before its reply was lost.
	if err != nil && len(mounts) == 0 {
		return err
	}
	if *mount == "" {
		return nil
	}
	path, err := filepath.Abs(*mount)
	if err != nil || slices.Contains(mounts, path) {
		return err
	}
	if len(mounts) == 0 {
		return fmt.Errorf("volume %s is unlocked, but this bunker has no mount for it", *slot)
	}
	if err := os.MkdirAll(path, 0o755); err != nil {
		return err
	}
	return unix.Mount(mounts[0], path, "", unix.MS_BIND, "")
}
