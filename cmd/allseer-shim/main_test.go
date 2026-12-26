//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/stringNameMahin/ALLSEER/internal/ipc"
	"github.com/stringNameMahin/ALLSEER/internal/session"
	"github.com/stringNameMahin/ALLSEER/pkg/ece"
)

// The shim re-executes itself as the held launcher; under test that is this
// binary.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == holdArg {
		os.Exit(hold(os.Args[2:]))
	}
	os.Exit(m.Run())
}

// fakeDaemon answers the shim. onStart decides what StartSession does.
type fakeDaemon struct {
	onStart func(ctx context.Context) error

	mu        sync.Mutex
	cancelled []string
	ended     []int
}

func (f *fakeDaemon) Call(ctx context.Context, _ ipc.Peer, method string, params json.RawMessage) (any, error) {
	switch method {
	case ipc.MethodStatus:
		return ipc.StatusResponse{ProtocolVersion: ipc.ProtocolVersion}, nil
	case ipc.MethodCreateSession:
		return ipc.CreateSessionResponse{SessionID: "s-1", Envelope: &ece.Envelope{}}, nil
	case ipc.MethodStartSession:
		return struct{}{}, f.onStart(ctx)
	case ipc.MethodCancelSession:
		var req ipc.CancelSessionRequest
		_ = json.Unmarshal(params, &req)
		f.mu.Lock()
		f.cancelled = append(f.cancelled, req.Reason)
		f.mu.Unlock()
		return session.Session{ID: "s-1", State: session.StateTerminated}, nil
	case ipc.MethodEndSession:
		var req ipc.EndSessionRequest
		_ = json.Unmarshal(params, &req)
		f.mu.Lock()
		f.ended = append(f.ended, req.ExitCode)
		f.mu.Unlock()
		return session.Session{ID: "s-1", State: session.StateCompleted}, nil
	case ipc.MethodGetSession:
		return session.Session{ID: "s-1", State: session.StateActive}, nil
	}
	return nil, ipc.Errorf(ipc.ErrCodeInvalidRequest, "unexpected %s", method)
}

func (f *fakeDaemon) Stream(ctx context.Context, _ ipc.Peer, _ string, _ json.RawMessage, open func() error, _ func(any) error) error {
	if err := open(); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

func (f *fakeDaemon) calls() (cancelled []string, ended []int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.cancelled...), append([]int(nil), f.ended...)
}

// launch runs the shim against f with an agent that creates marker. It
// returns the shim's exit code and whether the agent ran.
func launch(t *testing.T, f *fakeDaemon) (int, bool) {
	t.Helper()
	dir := t.TempDir()
	srv := &ipc.SocketServer{Path: filepath.Join(dir, "d.sock"), Mode: 0o600, Handler: f}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() { cancel(); _ = srv.Shutdown(context.Background()) })

	marker := filepath.Join(dir, "agent-ran")
	code := run([]string{"--socket", srv.Path, "--yes", "--quiet", "--no-tty-approvals",
		"--workspace", dir, "--prompt", "run the tests", "--", "touch", marker})
	_, err := os.Stat(marker)
	return code, err == nil
}

// The agent runs once the daemon has started the session, and the session is
// ended with its exit code.
func TestAgentRunsAfterStart(t *testing.T) {
	f := &fakeDaemon{onStart: func(context.Context) error { return nil }}
	code, ran := launch(t, f)
	if code != 0 || !ran {
		t.Fatalf("exit %d, agent ran %v; want 0 and true", code, ran)
	}
	cancelled, ended := f.calls()
	if len(cancelled) != 0 || len(ended) != 1 || ended[0] != 0 {
		t.Fatalf("cancelled %v, ended %v; want one EndSession with code 0", cancelled, ended)
	}
}

// A start the daemon refuses leaves nothing behind: the agent does not run
// and the session is cancelled instead of waiting to expire.
func TestRefusedStartCancelsTheSession(t *testing.T) {
	f := &fakeDaemon{onStart: func(context.Context) error {
		return ipc.Errorf(ipc.ErrCodePermissionDenied, "not a child of the caller")
	}}
	code, ran := launch(t, f)
	if code != exitNotLaunched || ran {
		t.Fatalf("exit %d, agent ran %v; want %d and false", code, ran, exitNotLaunched)
	}
	cancelled, _ := f.calls()
	if len(cancelled) != 1 || !strings.Contains(cancelled[0], "could not be started") {
		t.Fatalf("cancelled %v, want one cancel naming the failed start", cancelled)
	}
}

// Ctrl-C before the agent is released cancels the launch and the session.
// It used to kill the shim and leave the session holding a slot.
func TestInterruptBeforeReleaseCancelsTheSession(t *testing.T) {
	f := &fakeDaemon{onStart: func(ctx context.Context) error {
		_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
		<-ctx.Done()
		return ctx.Err()
	}}
	code, ran := launch(t, f)
	if code != 128+int(syscall.SIGINT) || ran {
		t.Fatalf("exit %d, agent ran %v; want %d and false", code, ran, 128+int(syscall.SIGINT))
	}
	cancelled, ended := f.calls()
	if len(cancelled) != 1 || len(ended) != 0 {
		t.Fatalf("cancelled %v, ended %v; want one cancel and no end", cancelled, ended)
	}
}

// Only a daemon that is working keeps the agent running. One that answers to
// say it has stopped judging is as good as gone.
func TestAStalledDaemonDoesNotGovern(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{nil, true},
		{ipc.Errorf(ipc.ErrCodeBusy, "full"), true},
		{ipc.Errorf(ipc.ErrCodeStalled, "nothing judged for 20s"), false},
		{errors.New("connection refused"), false},
	} {
		if got := governs(c.err); got != c.want {
			t.Errorf("governs(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}
