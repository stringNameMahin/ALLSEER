//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stringNameMahin/ALLSEER/internal/ipc"
	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/ece"
)

// Only words count as an answer, so a line meant for the agent decides nothing.
func TestOnlyWordsAnswerAnApproval(t *testing.T) {
	for in, want := range map[string]struct{ approved, ok bool }{
		"y": {true, true}, "Yes": {true, true}, " YES \r": {true, true},
		"n": {false, true}, "No ": {false, true},
		"": {}, " ": {}, "\r": {}, "/exit": {}, "yes please": {}, "yy": {}, "1": {}, "not": {}, "\x1b[A": {},
	} {
		approved, ok := parseAnswer(in)
		if approved != want.approved || ok != want.ok {
			t.Errorf("%q: approved %v, an answer %v; want %+v", in, approved, ok, want)
		}
	}
}

func TestTheUsersVariablesWin(t *testing.T) {
	got := missingFrom([]string{"A=1", "B=", "PATH=/bin"}, map[string]string{"A": "0", "B": "0", "D": "4", "C": "3=x"})
	if strings.Join(got, " ") != "C=3=x D=4" {
		t.Errorf("added %q, want only the variables that are not set", got)
	}
	if got := missingFrom(nil, nil); len(got) != 0 {
		t.Errorf("added %q for an agent that needs nothing", got)
	}
}

// createSpy keeps the request a session was created with, and answers with an
// agent that needs a variable.
type createSpy struct {
	fakeDaemon
	mu  sync.Mutex
	req ipc.CreateSessionRequest
}

func (s *createSpy) Call(ctx context.Context, p ipc.Peer, method string, params json.RawMessage) (any, error) {
	out, err := s.fakeDaemon.Call(ctx, p, method, params)
	if resp, ok := out.(ipc.CreateSessionResponse); ok {
		s.mu.Lock()
		defer s.mu.Unlock()
		_ = json.Unmarshal(params, &s.req)
		resp.Agent, resp.Environment, resp.EnvironmentReason = "The Tool", map[string]string{"TOOL_OFFLINE": "1", "TOOL_MINE": "no"}, "updates are off"
		return resp, err
	}
	return out, err
}

// A launch needs no task, passes on the agent's name and the profile asked
// for, and gives the agent the variables its profile wants.
func TestLaunchWithoutATask(t *testing.T) {
	t.Setenv("TOOL_MINE", "yes")
	dir := t.TempDir()
	s := &createSpy{fakeDaemon: fakeDaemon{onStart: func(context.Context) error { return nil }}}
	srv := &ipc.SocketServer{Path: filepath.Join(dir, "d.sock"), Mode: 0o600, Handler: s}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() { cancel(); _ = srv.Shutdown(context.Background()) })

	tool, out := filepath.Join(dir, "tool"), filepath.Join(dir, "out")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\necho \"$TOOL_OFFLINE $TOOL_MINE\" > \"$1\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	args := []string{"--socket", srv.Path, "--yes", "--quiet", "--no-tty-approvals", "--workspace", dir}
	if code := run(append(args, "--agent", "other", "--", tool, out)); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if got, _ := os.ReadFile(out); string(got) != "1 yes\n" {
		t.Errorf("the agent saw %q, want the profile's variable and the user's own", got)
	}
	if s.req.Prompt != "" || s.req.AgentIdentity != "tool" || s.req.Profile != "other" {
		t.Errorf("request %+v", s.req)
	}

	// A file that was meant to hold the task and does not is a mistake.
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run(append(args, "--prompt-file", empty, "--", tool, out)); code != exitNotLaunched {
		t.Errorf("an empty prompt file: exit %d, want %d", code, exitNotLaunched)
	}
}

// The person approving sees why each thing is expected, and what reaches a
// credential even when the list is left out.
func TestTheApproverSeesTheReasons(t *testing.T) {
	r := &ipc.CreateSessionResponse{SessionID: "s-1", Warnings: []string{"this task may use your SSH keys"},
		Envelope: &ece.Envelope{
			Grants: []capability.Grant{{Kind: capability.KindFileRead, Rationale: "private keys, for ssh only",
				Selector: capability.Selector{PathPatterns: []string{"/home/u/.ssh/id_*"}, Executables: []string{"/usr/bin/ssh"}}}},
			Denials: []capability.Grant{{Kind: capability.KindFileRead, Rationale: "never part of a task",
				Selector: capability.Selector{PathPatterns: []string{"/etc/shadow"}}}},
		}}
	list := []string{"private keys, for ssh only", "/home/u/.ssh/id_*; only by /usr/bin/ssh", "never part of a task", "/etc/shadow"}
	for _, quiet := range []bool{false, true} {
		var out bytes.Buffer
		printEnvelope(&out, r, nil, quiet)
		for _, want := range list {
			if strings.Contains(out.String(), want) == quiet {
				t.Errorf("quiet %v: %q shown is %v\n%s", quiet, want, !quiet, out.String())
			}
		}
		if !strings.Contains(out.String(), "WARNING: this task may use your SSH keys") {
			t.Errorf("quiet %v leaves out the warning", quiet)
		}
	}
}
