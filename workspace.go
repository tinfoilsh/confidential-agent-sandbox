package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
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

	volumeControl  = "/run/tinfoil/volumes/%s/control.sock"
	volumeDevice   = "/dev/mapper/tinfoil-volume-%s"
	workspaceSlot  = "workspace"
	legacySlot     = "legacy"
	volumeFormat   = 0x02
	maxVolumeReply = 256
	volumeConnect  = 10 * time.Second
	legacyFormat   = 0x01
)

var (
	errIdentityConflict = ownerError{"identity_conflict", http.StatusConflict}
	errWorkspaceLocked  = ownerError{"the workspace is locked; unlock it first", http.StatusConflict}
	errNotMember        = ownerError{"only a member of the unlocked bunker may enroll it", http.StatusForbidden}
)

// workspace owns this boot's Perimeter credentials in /run/perimeter and its volume unlock.
type workspace struct {
	instance  string
	perimeter string // directory of the Perimeter identity and Perimeter pin
	uid, gid  int    // the sandbox user, who reads both
	mount     string // where the workspace volume is mounted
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
func (w *workspace) status() (status, error) {
	s := status{Protocol: ownerProtocol, InstanceID: w.instance, Volume: volumeState(w.mount)}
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
	unlockCtx, cancel := context.WithTimeout(ctx, unlockTimeout)
	defer cancel()
	err := unlockVolume(unlockCtx, workspaceSlot, disk, initialize, false)
	// A previous request may have opened the disk before its reply was lost.
	if err != nil && !mounted(w.mount) {
		return status{}, ownerError{"unlock failed: " + err.Error(), http.StatusBadGateway}
	}
	return w.status()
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
func (w *workspace) members(change, value, endorsement string) ([]string, error) {
	var key ssh.PublicKey
	if change != "" {
		parsed, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(value))
		if err != nil || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("a member must be one SSH public key without options")
		}
		key = parsed
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !mounted(w.mount) {
		return nil, errWorkspaceLocked
	}
	data, err := os.ReadFile(w.memberKeys)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	keys := slices.DeleteFunc(strings.Split(string(data), "\n"), func(k string) bool { return k == "" || key != nil && sameKey(k, key) })
	if change == "add" {
		keys = append(keys, authorizedKey(key))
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

// unlockVolume sends key to the CVM's worker for the volume in slot, which formats only a blank
// volume and rejects initializing any other. A legacy key is the key file confidential-ubuntu's
// workspace-unlock hashed to open a pre-Argon2id volume.
func unlockVolume(ctx context.Context, slot string, key []byte, initialize, legacy bool) error {
	control, format, operation := fmt.Sprintf(volumeControl, slot), byte(volumeFormat), byte('u')
	if legacy {
		digest := sha512.Sum512(key)
		defer clear(digest[:])
		key, format = digest[:], legacyFormat
	}
	if initialize {
		operation = 'i'
	}
	reply, err := askVolume(ctx, control, format, operation, key)
	if err == nil && initialize && reply == "rejected" {
		reply, err = askVolume(ctx, control, format, 'u', key)
	}
	if err == nil && reply != "ok" {
		err = fmt.Errorf("volume worker answered %q", reply)
	}
	return err
}

func askVolume(ctx context.Context, control string, format, operation byte, key []byte) (string, error) {
	conn, err := (&net.Dialer{Timeout: volumeConnect}).DialContext(ctx, "unixpacket", control)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	request := append([]byte{format, operation}, key...)
	defer clear(request)
	if _, err := conn.Write(request); err != nil {
		return "", err
	}
	reply := make([]byte, maxVolumeReply)
	n, err := conn.Read(reply)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return string(reply[:n]), err
}

func volumeState(mount string) string {
	if mounted(mount) {
		return "unlocked"
	}
	return "locked"
}

// mounted reports whether the unlocked volume is at mount: the worker mounts it as writable ext4.
func mounted(mount string) bool {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		fields, source, _ := strings.Cut(line, " - ")
		point, filesystem := strings.Fields(fields), strings.Fields(source)
		if len(point) >= 6 && len(filesystem) > 0 && point[4] == mount && filesystem[0] == "ext4" &&
			slices.Contains(strings.Split(point[5], ","), "rw") {
			return true
		}
	}
	return false
}

// volumeMounts lists where this bunker sees the whole unlocked volume in slot, which the worker
// mounts from the slot's device.
func volumeMounts(slot string) []string {
	data, _ := os.ReadFile("/proc/self/mountinfo")
	var mounts []string
	for line := range strings.SplitSeq(string(data), "\n") {
		fields, source, _ := strings.Cut(line, " - ")
		point, filesystem := strings.Fields(fields), strings.Fields(source)
		if len(point) >= 5 && len(filesystem) > 1 && point[3] == "/" && filesystem[0] == "ext4" &&
			filesystem[1] == fmt.Sprintf(volumeDevice, slot) {
			mounts = append(mounts, point[4])
		}
	}
	return mounts
}

// perimeterPin accepts exactly "ssh-ed25519 <key>" and returns its known_hosts line.
func perimeterPin(key string) ([]byte, error) {
	parsed, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(key))
	if err != nil || len(rest) != 0 || parsed.Type() != ssh.KeyAlgoED25519 || authorizedKey(parsed) != key {
		return nil, errors.New("monitor_host_key must be one ssh-ed25519 public key without a comment")
	}
	return []byte(perimeterPinHost + key + "\n"), nil
}

// sameKey reports whether an authorized_keys line holds key, whatever its comment.
func sameKey(line string, key ssh.PublicKey) bool {
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	return err == nil && bytes.Equal(parsed.Marshal(), key.Marshal())
}

func authorizedKey(key ssh.PublicKey) string {
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n")
}
