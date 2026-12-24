//go:build linux

package ipc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func init() { DaemonUID = uint32(os.Getuid()) }

// A socket somebody else serves can tell a launcher its agent is governed. The
// path comes from the environment, so only root's answer counts.
func TestOnlyTheDaemonsUserIsBelieved(t *testing.T) {
	s, _ := serve(t)
	DaemonUID++
	defer func() { DaemonUID-- }()
	if _, err := Dial(context.Background(), s.Path); err == nil || !strings.Contains(err.Error(), "not the governance daemon") {
		t.Errorf("Dial: %v, want the server refused", err)
	}
	if _, err := (&SocketClient{Path: s.Path}).StreamApprovals(context.Background()); err == nil {
		t.Error("a stream was opened to it")
	}
}

type crashing struct{ testHandler }

func (c *crashing) Call(ctx context.Context, p Peer, method string, params json.RawMessage) (any, error) {
	if method == MethodListSessions {
		panic("a bug")
	}
	return c.testHandler.Call(ctx, p, method, params)
}

// One request that hits a bug fails, and the next one is served.
func TestACrashingRequestFailsAlone(t *testing.T) {
	var logs bytes.Buffer
	s := &SocketServer{Path: filepath.Join(t.TempDir(), "d.sock"), Mode: 0o600, Logger: slog.New(slog.NewTextHandler(&logs, nil)),
		Handler: &crashing{testHandler{streamed: make(chan struct{})}}}
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx) }()
	c := &SocketClient{Path: s.Path}
	var pe *Error
	if err := c.call(ctx, MethodListSessions, nil, nil); !errors.As(err, &pe) || pe.Code != ErrCodeInternal {
		t.Errorf("the request that crashed: %v, want an internal error", err)
	}
	if _, err := c.Status(ctx); err != nil {
		t.Errorf("the next request: %v", err)
	}
	if err := s.Shutdown(ctx); err != nil {
		t.Errorf("shutting down: %v", err)
	}
	if !strings.Contains(logs.String(), "a bug") || !strings.Contains(logs.String(), "trust_test.go") {
		t.Errorf("the log does not say what crashed and where: %s", logs.String())
	}
}
