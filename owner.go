package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/coder/websocket"
	"github.com/flynn/noise"
	"golang.org/x/crypto/ssh"
)

const (
	ownerProtocol = "sandbox-owner-v1"
	maxOwnerBytes = 512 << 10
	adminGrant    = "tinfoil-bunker-grant-v1\x00"
)

var instancePattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ownerServer serves the owner socket. The measured owner may make every call, an admin may unlock and
// enroll, members listed on the unlocked volume may open shells and read the endorsement, and every
// other key is refused.
type ownerServer struct {
	key        ssh.PublicKey
	sessionKey noise.DHKey
	instance   string
	workspace  *workspace
	shells     *shells
}

// ownerHello opens a session as RPC or as one shell of the given size.
type ownerHello struct {
	Open  string `json:"open"`
	Cols  uint32 `json:"cols"`
	Rows  uint32 `json:"rows"`
	Grant []byte `json:"grant"`
}

// ownerError is a failure the owner sees; class names the shared contract's error.
type ownerError struct {
	class  string
	status int
}

func (e ownerError) Error() string { return e.class }

// respond encodes an effect's value, or its failure as {"error": ...}.
func respond(value any, err error) Reply {
	status := http.StatusOK
	if err != nil {
		status = http.StatusBadRequest
		var known ownerError
		if errors.As(err, &known) {
			status = known.status
		}
		value = map[string]any{"error": err.Error()}
	}
	body, _ := json.Marshal(value)
	return Reply{Status: status, Body: body}
}

func (s *ownerServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var hello ownerHello
	c, signer, err := Accept(w, r, s.sessionKey, ownerProtocol, &hello)
	if err != nil {
		return
	}
	switch {
	case bytes.Equal(signer.Marshal(), s.key.Marshal()):
		s.serveOwner(r.Context(), c, hello)
	case s.isAdmin(signer, hello.Grant):
		s.serveAdmin(r.Context(), c, hello, signer)
	case s.isMember(signer):
		s.serveMember(r.Context(), c, hello)
	default:
		c.Conn.Close(websocket.StatusPolicyViolation, errSignature.Error())
	}
}

// serveOwner gives the measured owner every call or a shell.
func (s *ownerServer) serveOwner(ctx context.Context, c *Channel, hello ownerHello) {
	switch hello.Open {
	case "rpc":
		c.ServeRPC(ctx, maxOwnerBytes, func(ctx context.Context, call Call) Reply {
			effect := s.ownerRoute(call)
			if effect == nil {
				return respond(nil, errMalformed)
			}
			return respond(effect(ctx))
		})
	case "shell":
		s.shells.serve(ctx, c, hello.Cols, hello.Rows)
	default:
		c.Conn.Close(websocket.StatusPolicyViolation, errMalformed.Error())
	}
}

// serveMember gives a listed member a shell or the endorsement, and nothing else.
func (s *ownerServer) serveMember(ctx context.Context, c *Channel, hello ownerHello) {
	switch hello.Open {
	case "rpc":
		c.ServeRPC(ctx, maxOwnerBytes, func(_ context.Context, call Call) Reply {
			if call.Method+" "+call.Path == "GET /endorsement" && len(call.Body) == 0 {
				return respond(s.workspace.endorsed())
			}
			return respond(nil, errMalformed)
		})
	case "shell":
		s.shells.serve(ctx, c, hello.Cols, hello.Rows)
	default:
		c.Conn.Close(websocket.StatusPolicyViolation, errMalformed.Error())
	}
}

// serveAdmin gives an admin the calls that bring a restarted bunker back, and nothing else. Its grant
// never expires, so enrolling also needs the unlocked volume to still list it as a member.
func (s *ownerServer) serveAdmin(ctx context.Context, c *Channel, hello ownerHello, admin ssh.PublicKey) {
	if hello.Open != "rpc" {
		c.Conn.Close(websocket.StatusPolicyViolation, errMalformed.Error())
		return
	}
	c.ServeRPC(ctx, maxOwnerBytes, func(ctx context.Context, call Call) Reply {
		switch call.Method + " " + call.Path {
		case "GET /status":
		case "POST /enroll":
			// The volume lists the members, so the admin's disk key unlocks it before the admin is looked up there.
			var in unlockInput
			if json.Unmarshal(call.Body, &in) != nil {
				return respond(nil, errMalformed)
			}
			if _, err := s.workspace.open(context.WithoutCancel(ctx), in); err != nil {
				return respond(nil, err)
			}
			if !s.isMember(admin) {
				return respond(nil, errNotMember)
			}
		default:
			return respond(nil, errMalformed)
		}
		effect := s.ownerRoute(call)
		if effect == nil {
			return respond(nil, errMalformed)
		}
		return respond(effect(ctx))
	})
}

// isAdmin reports whether the owner signed grant for key and this instance, which a locked bunker can check.
func (s *ownerServer) isAdmin(key ssh.PublicKey, grant []byte) bool {
	message := adminGrant + s.instance + "\x00" + authorizedKey(key)
	return verifies(s.key, []byte(message), grant)
}

// isMember reports whether key is listed on the volume, as sshd reads it; a locked bunker has no members.
func (s *ownerServer) isMember(key ssh.PublicKey) bool {
	members, err := s.workspace.members("", "", "")
	return err == nil && slices.ContainsFunc(members, func(line string) bool { return sameKey(line, key) })
}

// serveLocal answers root's calls on the owner socket with the owner's routes.
func (s *ownerServer) serveLocal(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxOwnerBytes))
	reply := respond(nil, errMalformed)
	if effect := s.ownerRoute(Call{Method: r.Method, Path: r.URL.Path, Body: body}); err == nil && effect != nil {
		reply = respond(effect(r.Context()))
	}
	w.WriteHeader(reply.Status)
	w.Write(reply.Body)
}

// ownerRoute binds an owner call to its effect.
func (s *ownerServer) ownerRoute(call Call) func(context.Context) (any, error) {
	if (call.Method == http.MethodGet) != (len(call.Body) == 0) {
		return nil
	}
	switch call.Method + " " + call.Path {
	case "GET /status":
		return func(context.Context) (any, error) { return s.workspace.status() }
	case "POST /enroll":
		var in enrollInput
		if json.Unmarshal(call.Body, &in) == nil {
			// An unlock outlives a lost connection; a retry waits for it and finds it done.
			return func(ctx context.Context) (any, error) { return s.workspace.enroll(context.WithoutCancel(ctx), in) }
		}
	case "POST /unlock":
		var in unlockInput
		if json.Unmarshal(call.Body, &in) == nil {
			return func(ctx context.Context) (any, error) { return s.workspace.open(context.WithoutCancel(ctx), in) }
		}
	case "GET /members":
		return func(context.Context) (any, error) { return s.workspace.members("", "", "") }
	case "POST /members/add", "POST /members/remove":
		var in memberInput
		if json.Unmarshal(call.Body, &in) == nil {
			change := strings.TrimPrefix(call.Path, "/members/")
			return func(context.Context) (any, error) {
				return s.workspace.members(change, in.Key, in.Endorsement)
			}
		}
	}
	return nil
}

// parseOwnerKey reads the measured owner key: one SSH public key in
// authorized_keys form, or the "ed25519:" spelling older launches measure.
func parseOwnerKey(value string) (ssh.PublicKey, error) {
	if encoded, legacy := strings.CutPrefix(value, "ed25519:"); legacy {
		key, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil, errors.New("SANDBOX_OWNER_PUBLIC_KEY must be ed25519: followed by the base64 of an Ed25519 public key")
		}
		return ssh.NewPublicKey(ed25519.PublicKey(key))
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(value))
	if err != nil || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("SANDBOX_OWNER_PUBLIC_KEY must be one SSH public key without options")
	}
	return key, nil
}
