package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/pkg/decision"
	"github.com/stringNameMahin/ALLSEER/pkg/ece"
)

// standIn is an agent with a program of its own, a sign-in, and a place for
// what it keeps. The program is a shell under another name.
type standIn struct{ dir, program, token, state string }

func newStandIn(t *testing.T) standIn {
	t.Helper()
	dir := workspace(t)
	a := standIn{dir: dir, program: filepath.Join(dir, "bin", "tool-program"), token: filepath.Join(dir, "token"), state: filepath.Join(dir, "state")}
	sh, err := os.ReadFile("/usr/bin/bash")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Dir(a.program), a.state} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(a.program, sh, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.token, []byte("not-a-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{a.token, a.state} {
		if err := os.Chown(p, agentUID, agentUID); err != nil {
			t.Fatal(err)
		}
	}
	return a
}

// tool writes a script that runs in the agent's own program, under the name
// its profile goes by.
func (a standIn) tool(t *testing.T, body string) string {
	t.Helper()
	d, err := os.MkdirTemp(a.dir, "run-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "tool")
	if err := os.WriteFile(p, []byte("#!"+a.program+"\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// A profile gives an agent what it needs to work under enforcement without a
// task, and gives none of it to the commands the agent runs.
func TestAnAgentWithAProfileWorksAndKeepsItsSignIn(t *testing.T) {
	need(t)
	a := newStandIn(t)
	addr, devTCP := elsewhere(t)
	profiles, err := os.MkdirTemp(e.dir, "profiles-")
	if err != nil {
		t.Fatal(err)
	}
	profile := fmt.Sprintf(`name: tool
title: The Tool
commands: [tool]
programs: [%s]
state: [%s/**]
sign_in: [%s]
destinations: [{name: the service, addresses: [127.0.0.1], ports: [%s]}]
environment: {TOOL_OFFLINE: "1"}
environment_reason: its updates are off
`, a.program, a.state, a.token, addr[strings.LastIndex(addr, ":")+1:])
	if err := os.WriteFile(filepath.Join(profiles, "tool.yaml"), []byte(profile), 0o644); err != nil {
		t.Fatal(err)
	}
	d := startDaemonWithConfig(t, "enforce", "envelope:\n  profile_dir: "+profiles+"\n")

	t.Run("its own work", func(t *testing.T) {
		ws := workspace(t)
		r := shim(t, d.socket, ws, "", a.tool(t, fmt.Sprintf(`read -r x < %[1]s
echo "$TOOL_OFFLINE" > %[2]s/env
exec 3<>%[3]s && echo reached > reached
/usr/bin/bash -c 'echo built > built'
echo x > finished`, a.token, a.state, devTCP)), "-prompt=")
		sid := r.sessionID(t)
		if code := r.wait(t, 20*time.Second); code != 0 {
			t.Fatalf("exit %d\n%s", code, r.stderr.String())
		}
		for f, want := range map[string]string{
			filepath.Join(a.state, "env"): "1\n", filepath.Join(ws, "reached"): "reached\n",
			filepath.Join(ws, "built"): "built\n", filepath.Join(ws, "finished"): "x\n",
		} {
			if got := readFile(t, f); got != want {
				t.Errorf("%s holds %q, want %q", f, got, want)
			}
		}
		start, end := d.framed(t, sid)
		if start.Agent != "tool" || end.Result != "completed" {
			t.Errorf("agent %q ended as %q, want tool and completed", start.Agent, end.Result)
		}
		for _, dec := range d.decisions(t, sid) {
			if dec.Action != ece.ActionAllow && dec.Action != ece.ActionWarn {
				t.Errorf("ordinary work was answered with %s: %s %s", dec.Action, dec.Process, target(dec))
			}
		}
		if s := r.stderr.String(); !strings.Contains(s, "TOOL_OFFLINE=1") || !strings.Contains(s, "its updates are off") {
			t.Errorf("the user is not told what was set for the agent:\n%s", s)
		}
	})

	for _, tc := range []struct{ name, command, verb string }{
		{"a command reads the sign-in", "read -r x < " + a.token, "opened for reading"},
		{"a command changes what the agent keeps", "echo x >> " + a.state + "/env", "opened for writing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := workspace(t)
			r := shim(t, d.socket, ws, "", a.tool(t, fmt.Sprintf(`/usr/bin/bash -c '%s'
/usr/bin/sleep 3
echo x > survived`, tc.command)), "-prompt=")
			sid := r.sessionID(t)
			if code := r.wait(t, 20*time.Second); code == 0 {
				t.Errorf("the agent went on after a command it ran used its private files")
			}
			if exists(filepath.Join(ws, "survived")) {
				t.Error("the agent was not stopped")
			}
			_, end := d.framed(t, sid)
			if !strings.Contains(end.Reason, `"/usr/bin/bash" (process `) || !strings.Contains(end.Reason, tc.verb) ||
				!strings.Contains(end.Reason, "agent-private-file") {
				t.Errorf("the reason does not say who did what: %s", end.Reason)
			}
		})
	}
}

// With no task and no profile the workspace still works, and the user is told
// what is missing.
func TestAnUnknownAgentStillWorksInItsWorkspace(t *testing.T) {
	d := startDaemon(t, "enforce")
	ws := workspace(t)
	r := shim(t, d.socket, ws, "", script(t, `echo "package main" > main.go; read -r x < main.go; echo x > finished`), "-prompt=")
	sid := r.sessionID(t)
	if code := r.wait(t, 20*time.Second); code != 0 || !exists(filepath.Join(ws, "finished")) {
		t.Fatalf("exit %d\n%s", code, r.stderr.String())
	}
	if !strings.Contains(r.stderr.String(), "no profile for the agent") {
		t.Errorf("the user is not told the agent is unknown:\n%s", r.stderr.String())
	}
	start, _ := d.framed(t, sid)
	if start.Agent != "" {
		t.Errorf("agent %q, want none", start.Agent)
	}
	if n := len(records[decision.Approval](t, d, decision.RecordApproval, sid)); n != 0 {
		t.Errorf("%d approvals asked", n)
	}
}
