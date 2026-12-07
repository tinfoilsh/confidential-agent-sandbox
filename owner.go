package main

import (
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
)

var instancePattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ownerServer serves the owner socket. The measured owner may make every call, members listed on the
// unlocked volume may open shells and read the endorsement, and every other key is refused.
type ownerServer struct {
	key        ssh.PublicKey
	sessionKey noise.DHKey
	instance   string
	workspace  *workspace
	shells     *shells
}

// ownerHello opens a session as RPC or as one shell of the given size.
type ownerHello struct {
	Open string `json:"open"`
	Cols uint32 `json:"cols"`
	Rows uint32 `json:"rows"`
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
	var route func(Call) func(context.Context) (any, error)
	switch {
	case authorizedKey(signer) == authorizedKey(s.key):
		route = s.ownerRoute
	case s.isMember(r.Context(), signer):
		route = s.memberRoute
	default:
		c.Conn.Close(websocket.StatusPolicyViolation, errSignature.Error())
		return
	}
	switch hello.Open {
	case "rpc":
		c.ServeRPC(r.Context(), maxOwnerBytes, func(ctx context.Context, call Call) Reply {
			effect := route(call)
			if effect == nil {
				return respond(nil, errMalformed)
			}
			return respond(effect(ctx))
		})
	case "shell":
		s.shells.serve(r.Context(), c, hello.Cols, hello.Rows)
	default:
		c.Conn.Close(websocket.StatusPolicyViolation, errMalformed.Error())
	}
}

// isMember reports whether key is listed on the volume, as sshd reads it; a locked bunker has no members.
func (s *ownerServer) isMember(ctx context.Context, key ssh.PublicKey) bool {
	members, err := s.workspace.members(ctx, "", "", "")
	return err == nil && slices.Contains(members, authorizedKey(key))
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
		return func(ctx context.Context) (any, error) { return s.workspace.status(ctx) }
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
		return func(ctx context.Context) (any, error) { return s.workspace.members(ctx, "", "", "") }
	case "POST /members/add", "POST /members/remove":
		var in memberInput
		if json.Unmarshal(call.Body, &in) == nil {
			change := strings.TrimPrefix(call.Path, "/members/")
			return func(ctx context.Context) (any, error) {
				return s.workspace.members(ctx, change, in.Key, in.Endorsement)
			}
		}
	}
	return nil
}

// memberRoute binds the one call a member may make besides opening a shell.
func (s *ownerServer) memberRoute(call Call) func(context.Context) (any, error) {
	if call.Method+" "+call.Path == "GET /endorsement" && len(call.Body) == 0 {
		return func(context.Context) (any, error) { return s.workspace.endorsed() }
	}
	return nil
}

// parseOwnerKey reads the measured owner key: one SSH public key in canonical
// authorized_keys form, or the "ed25519:" spelling older launches measure.
func parseOwnerKey(value string) (ssh.PublicKey, error) {
	if encoded, legacy := strings.CutPrefix(value, "ed25519:"); legacy {
		key, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil, errors.New("SANDBOX_OWNER_PUBLIC_KEY must be ed25519: followed by the base64 of an Ed25519 public key")
		}
		return ssh.NewPublicKey(ed25519.PublicKey(key))
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(value))
	if err != nil || authorizedKey(key) != value {
		return nil, errors.New("SANDBOX_OWNER_PUBLIC_KEY must be one SSH public key without options or a comment")
	}
	return key, nil
}
