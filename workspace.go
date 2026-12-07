package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	agentIdentityFile = "identity"
	perimeterPinFile  = "known_hosts"
	perimeterPinHost  = "perimeter "
	diskKeySize       = 32
	// Formatting a new workspace can take minutes.
	unlockTimeout = 10 * time.Minute
)

var (
	volumeStates        = []string{"unlocked", "locked"}
	errIdentityConflict = ownerError{"identity_conflict", http.StatusConflict}
	errWorkspaceLocked  = ownerError{"the workspace is locked; unlock it first", http.StatusConflict}
)

// workspace owns this boot's Perimeter credentials in /run/perimeter and its volume unlock.
type workspace struct {
	instance  string
	perimeter string // directory of the Perimeter identity and Perimeter pin
	uid, gid  int    // the sandbox user, who reads both
	unlock    string // workspace-unlock
	// memberKeys lists the SSH keys the owner lets log in besides itself, on the volume.
	memberKeys string
	// endorsement is the owner's signature over this bunker's name and key, which members check, on the volume.
	endorsement string
	// network restarts perimeter-network once systemd runs it.
	network func(context.Context) error

	mu sync.Mutex
}

type status struct {
	Protocol        string  `json:"protocol"`
	InstanceID      string  `json:"instance_id"`
	Volume          string  `json:"volume"`
	MonitorIdentity *string `json:"monitor_identity"`
	MonitorHostKey  *string `json:"monitor_host_key"`
}

type unlockInput struct {
	DiskKey         string `json:"disk_key"`
	AllowInitialize bool   `json:"allow_initialize"`
}

type memberInput struct {
	Key         string `json:"key"`
	Endorsement string `json:"endorsement"`
}

type enrollInput struct {
	MonitorIdentitySeed string `json:"monitor_identity_seed"`
	MonitorHostKey      string `json:"monitor_host_key"`
	unlockInput
}

// status reports whether the volume is mounted, never inferred from missing files, and
// the Perimeter identity and Perimeter pin this boot holds.
func (w *workspace) status(ctx context.Context) (status, error) {
	s := status{Protocol: ownerProtocol, InstanceID: w.instance}
	volume, err := w.run(ctx, nil, "--status")
	s.Volume = strings.TrimSpace(volume)
	if err != nil || !slices.Contains(volumeStates, s.Volume) {
		return s, fmt.Errorf("workspace status: %q %v", s.Volume, err)
	}
	agent, err := w.identity()
	if agent != nil {
		key := authorizedKey(agent.PublicKey())
		s.MonitorIdentity = &key
	}
	pin, pinErr := os.ReadFile(filepath.Join(w.perimeter, perimeterPinFile))
	if pinErr == nil {
		key := strings.TrimSuffix(strings.TrimPrefix(string(pin), perimeterPinHost), "\n")
		s.MonitorHostKey = &key
	} else if !errors.Is(pinErr, os.ErrNotExist) {
		err = errors.Join(err, pinErr)
	}
	return s, err
}

// enroll installs the Perimeter identity and Perimeter pin, then unlocks the volume with the
// disk key. Re-enrolling the same identity only repins a restarted Perimeter. Initializing
// is left to the volume worker, which refuses a nonblank disk.
func (w *workspace) enroll(ctx context.Context, in enrollInput) (status, error) {
	seed, seedErr := base64.RawURLEncoding.DecodeString(in.MonitorIdentitySeed)
	disk, diskErr := base64.RawURLEncoding.DecodeString(in.DiskKey)
	defer clear(seed)
	defer clear(disk)
	pin, pinErr := perimeterPin(in.MonitorHostKey)
	if seedErr != nil || diskErr != nil || pinErr != nil || len(seed) != ed25519.SeedSize || len(disk) != diskKeySize {
		return status{}, errors.New("enroll needs a 32-byte monitor_identity_seed and disk_key and an ssh-ed25519 monitor_host_key")
	}
	agent := ed25519.NewKeyFromSeed(seed)
	defer clear(agent)
	public, err := ssh.NewPublicKey(agent.Public())
	if err != nil {
		return status{}, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	existing, err := w.identity()
	if err != nil {
		return status{}, err
	}
	if existing != nil && !bytes.Equal(existing.PublicKey().Marshal(), public.Marshal()) {
		return status{}, errIdentityConflict
	}
	changed, err := w.install(perimeterPinFile, pin)
	if err == nil && existing == nil {
		var block *pem.Block
		if block, err = ssh.MarshalPrivateKey(agent, ""); err == nil {
			private := pem.EncodeToMemory(block)
			clear(block.Bytes)
			_, err = w.install(agentIdentityFile, private)
			clear(private)
			changed = true
		}
	}
	if err == nil && changed {
		err = w.network(ctx)
	}
	if err != nil {
		return status{}, err
	}
	return w.openLocked(ctx, disk, in.AllowInitialize)
}

func (w *workspace) openLocked(ctx context.Context, disk []byte, initialize bool) (status, error) {
	args := []string{}
	if initialize {
		args = append(args, "--initialize")
	}
	unlockCtx, cancel := context.WithTimeout(ctx, unlockTimeout)
	defer cancel()
	if reply, err := w.run(unlockCtx, disk, args...); err != nil {
		return status{}, ownerError{"unlock failed: " + strings.TrimSpace(reply), http.StatusBadGateway}
	}
	return w.status(ctx)
}

// open unlocks the volume with the disk key, or initializes it when allowed and blank.
func (w *workspace) open(ctx context.Context, in unlockInput) (status, error) {
	disk, err := base64.RawURLEncoding.DecodeString(in.DiskKey)
	defer clear(disk)
	if err != nil || len(disk) != diskKeySize {
		return status{}, errors.New("unlock needs a 32-byte disk_key")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.openLocked(ctx, disk, in.AllowInitialize)
}

// members adds or removes one key, unless change is empty, and lists the keys. sshd reads them from the volume, so a locked bunker admits no members.
// An endorsement given with the change replaces the stored one.
func (w *workspace) members(ctx context.Context, change, value, endorsement string) ([]string, error) {
	var key string
	if change != "" {
		parsed, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(value))
		if err != nil || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("a member must be one SSH public key without options")
		}
		key = authorizedKey(parsed)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if volume, err := w.run(ctx, nil, "--status"); err != nil || strings.TrimSpace(volume) != "unlocked" {
		return nil, errWorkspaceLocked
	}
	data, err := os.ReadFile(w.memberKeys)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	keys := slices.DeleteFunc(strings.Split(string(data), "\n"), func(k string) bool { return k == "" || k == key })
	if change == "add" {
		keys = append(keys, key)
	}
	if change == "" {
		return keys, nil
	}
	if endorsement != "" {
		if err := os.WriteFile(w.endorsement, []byte(endorsement), 0o600); err != nil {
			return nil, err
		}
	}
	return keys, os.WriteFile(w.memberKeys, []byte(strings.Join(keys, "\n")+"\n"), 0o644)
}

// endorsed is the endorsement the owner last stored, or empty before the first member.
func (w *workspace) endorsed() (string, error) {
	data, err := os.ReadFile(w.endorsement)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	return string(data), err
}

// identity is the installed Perimeter identity, or nil.
func (w *workspace) identity() (ssh.Signer, error) {
	data, err := os.ReadFile(filepath.Join(w.perimeter, agentIdentityFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer clear(data)
	return ssh.ParsePrivateKey(data)
}

// install atomically replaces one file the sandbox user reads, reporting whether it changed.
func (w *workspace) install(name string, data []byte) (bool, error) {
	path := filepath.Join(w.perimeter, name)
	if current, err := os.ReadFile(path); err == nil && bytes.Equal(current, data) {
		return false, nil
	}
	if err := os.MkdirAll(w.perimeter, 0o750); err != nil {
		return false, err
	}
	if err := os.Chown(w.perimeter, -1, w.gid); err != nil {
		return false, err
	}
	file, err := os.CreateTemp(w.perimeter, "."+name+"-")
	if err != nil {
		return false, err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	err = errors.Join(err, file.Chown(w.uid, w.gid), file.Sync(), file.Close())
	if err == nil {
		err = os.Rename(file.Name(), path)
	}
	return err == nil, err
}

// run invokes workspace-unlock with input on stdin and returns its output.
func (w *workspace) run(ctx context.Context, input []byte, args ...string) (string, error) {
	command := exec.CommandContext(ctx, w.unlock, args...)
	command.Stdin = bytes.NewReader(input)
	output, err := command.CombinedOutput()
	return strings.ToValidUTF8(string(output), ""), err
}

// perimeterPin accepts exactly "ssh-ed25519 <key>" and returns its known_hosts line.
func perimeterPin(key string) ([]byte, error) {
	parsed, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(key))
	if err != nil || len(rest) != 0 || parsed.Type() != ssh.KeyAlgoED25519 || authorizedKey(parsed) != key {
		return nil, errors.New("monitor_host_key must be one ssh-ed25519 public key without a comment")
	}
	return []byte(perimeterPinHost + key + "\n"), nil
}

func authorizedKey(key ssh.PublicKey) string {
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n")
}
