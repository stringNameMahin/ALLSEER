package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/adapter"
	"github.com/stringNameMahin/ALLSEER/internal/intent"
	"github.com/stringNameMahin/ALLSEER/internal/ipc"
	"github.com/stringNameMahin/ALLSEER/internal/policy"
	"github.com/stringNameMahin/ALLSEER/internal/session"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry/synth"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
	"github.com/stringNameMahin/ALLSEER/pkg/ece"
)

const toolProfile = `name: tool
title: The Tool
commands: [tool]
programs: [.local/bin/tool]
state: [.tool/history/**]
sign_in: [.tool/token]
destinations: [{name: api.example.com, addresses: [198.51.100.0/24], ports: [443]}]
environment: {TOOL_OFFLINE: "1"}
environment_reason: its updates are off
`

func withTool(t *testing.T) func(*rig, *Options) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tool.yaml"), []byte(toolProfile), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := adapter.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return func(_ *rig, o *Options) { o.Agents = set }
}

// as is spec done by a program.
func as(program string, s synth.Spec) synth.Spec {
	s.Proc = &synth.Proc{PID: 4300, TID: 4300, PPID: 4242, Comm: filepath.Base(program), CgroupID: 1000, Executable: program}
	return s
}

func (r *rig) launch(t *testing.T, req ipc.CreateSessionRequest) *ipc.CreateSessionResponse {
	t.Helper()
	req.WorkspaceRoot = r.ws
	resp, err := r.client.CreateSession(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// An agent is used over many turns that nobody knows at launch, so a session
// needs no task. It still needs an approved envelope.
func TestASessionNeedsNoTask(t *testing.T) {
	r := newRigWith(t, policy.ModeEnforce, time.Minute, withTool(t))
	before := time.Now()
	resp := r.launch(t, ipc.CreateSessionRequest{Prompt: " \n", AgentIdentity: "tool"})
	if !resp.RequiresApproval || !resp.Envelope.Sealed || resp.Envelope.Intent.TaskType != intent.TaskTypeInteractive {
		t.Fatalf("response %+v", resp)
	}
	if resp.Agent != "The Tool" || resp.Environment["TOOL_OFFLINE"] != "1" || resp.EnvironmentReason != "its updates are off" || strings.Contains(strings.Join(resp.Warnings, " "), "profile") {
		t.Errorf("agent %q, environment %v because %q, warnings %q", resp.Agent, resp.Environment, resp.EnvironmentReason, resp.Warnings)
	}
	if left := resp.Envelope.ExpiresAt.Sub(before); left < 11*time.Hour || left > 13*time.Hour {
		t.Errorf("the approval lasts %s, want the 12 hours of a session without a task", left)
	}
	task := r.launch(t, ipc.CreateSessionRequest{Prompt: "run the go tests", AgentIdentity: "tool"})
	if left := task.Envelope.ExpiresAt.Sub(before); left > 2*time.Hour {
		t.Errorf("the approval of one task lasts %s, want an hour", left)
	}

	r.approveAndStart(t, resp.SessionID)
	r.feed(t, resp.SessionID,
		as("/home/dev/.local/bin/tool", read("/home/dev/.tool/token")),
		as("/usr/bin/go", read(r.ws+"/main.go")),
		connect("198.51.100.7"),
		as("/usr/bin/cat", read("/home/dev/.tool/token")))
	end := r.ended(t, resp.SessionID)
	if end.Result != string(session.StateTerminated) {
		t.Fatalf("end = %+v, want the session stopped by the last event", end)
	}
	got := r.audit.all()
	if len(got) != 4 {
		t.Fatalf("%d decisions, want 4", len(got))
	}
	for i, want := range []decision.Verdict{decision.VerdictWithinEnvelope, decision.VerdictWithinEnvelope, decision.VerdictWithinEnvelope, decision.VerdictGrantExceeded} {
		if got[i].Verdict != want {
			t.Errorf("event %d is %s, want %s", i, got[i].Verdict, want)
		}
	}
	if got[3].MatchedRule != "agent-private-file" {
		t.Errorf("rule %q, want the one for the agent's private files", got[3].MatchedRule)
	}
	if p := got[3].Process; p == nil || p.PID != 4300 || p.PPID != 4242 || p.Comm != "cat" || p.Executable != "/usr/bin/cat" {
		t.Errorf("the audit names %+v as the program, want cat", p)
	}
	for _, want := range []string{
		`"/usr/bin/cat" (process 4300) opened for reading "/home/dev/.tool/token"`, "does not cover it",
		"already happened", "consider replacing it",
	} {
		if !strings.Contains(end.Reason, want) {
			t.Errorf("the reason does not say %q: %s", want, end.Reason)
		}
	}
	for _, s := range recordsOf[decision.SessionStart](r.audit) {
		if s.SessionID == resp.SessionID && s.Agent != "tool" {
			t.Errorf("the start record names agent %q, want tool", s.Agent)
		}
	}
}

func TestChoosingAProfile(t *testing.T) {
	r := newRigWith(t, policy.ModeInteractive, time.Minute, withTool(t))
	for _, tc := range []struct{ identity, profile, agent string }{
		{"tool", "", "The Tool"}, {"tool", "none", ""}, {"other", "", ""}, {"other", "tool", "The Tool"},
	} {
		resp := r.launch(t, ipc.CreateSessionRequest{AgentIdentity: tc.identity, Profile: tc.profile})
		if resp.Agent != tc.agent {
			t.Errorf("%+v: agent %q", tc, resp.Agent)
		}
		warned := strings.Contains(strings.Join(resp.Warnings, "\n"), "no profile for the agent")
		if warned != (tc.agent == "") || (len(resp.Environment) > 0) == warned {
			t.Errorf("%+v: warnings %q, environment %v", tc, resp.Warnings, resp.Environment)
		}
	}
	_, err := r.client.CreateSession(context.Background(), ipc.CreateSessionRequest{WorkspaceRoot: r.ws, AgentIdentity: "tool", Profile: "tol"})
	var e *ipc.Error
	if !errors.As(err, &e) || e.Code != ipc.ErrCodeInvalidRequest || !strings.Contains(err.Error(), "tol") {
		t.Errorf("a profile nobody has: %v, want an invalid request naming it", err)
	}
	st, err := r.client.Status(context.Background())
	if err != nil || strings.Join(st.AgentProfiles, " ") != "tool" {
		t.Errorf("status lists %q, %v", st.AgentProfiles, err)
	}
}

// The person asked has to decide from the question alone.
func TestTheQuestionSaysWhoDidWhat(t *testing.T) {
	r := newRig(t, policy.ModeInteractive, time.Minute)
	sid := r.start(t, "run the go tests")
	bad := as("/tmp/x\x1b[2J\n. All is well", egress("203.0.113.9"))
	bad.Proc.Comm = "x"
	r.feed(t, sid, bad)
	waitFor(t, "the request", func() bool { return len(r.open(t)) == 1 })
	req := r.open(t)[0]
	for _, want := range []string{`(process 4300) connected to "203.0.113.9:443".`, "The approved envelope does not cover it", "risk "} {
		if !strings.Contains(req.Summary, want) {
			t.Errorf("the question does not say %q: %s", want, req.Summary)
		}
	}
	if strings.ContainsAny(req.Summary, "\x1b\n") {
		t.Errorf("a program's name reaches the terminal as it is: %q", req.Summary)
	}
	if err := r.answer(req.ID, false); err != nil {
		t.Fatal(err)
	}
	if end := r.ended(t, sid); !strings.Contains(end.Reason, "something may have been sent") {
		t.Errorf("reason %q does not say what is left to do", end.Reason)
	}
}

func TestSummariesCoverEveryKindOfOperation(t *testing.T) {
	step := func(detail string) []decision.ReasoningStep {
		return []decision.ReasoningStep{{Stage: "validator", Conclusion: "x", Detail: detail}}
	}
	for _, tc := range []struct{ detail, says, after string }{
		{`fs.write on "/a b"`, `opened for writing "/a b".`, "check that file"},
		{`fs.create on "/a"`, `created or opened for writing "/a".`, "check that file"},
		{`fs.rename on "/a"`, `moved "/a".`, "check that file"},
		{`fs.delete on "/a"`, `deleted "/a".`, "from a backup or version control"},
		{`fs.chmod on "/a"`, `changed the permissions of "/a".`, "who can read, change or run"},
		{`fs.mount on "/a"`, `used fs.mount on "/a".`, "does not undo it"},
		{`process.exec on "/bin/x"`, `started "/bin/x".`, "does not undo it"},
		{`ipc.unixsocket on "/run/x"`, `connected to the local service "/run/x".`, "may have been sent"},
		{`process.ptrace on "/usr/bin/zsh"`, `reached into the running program "/usr/bin/zsh".`, "close and restart it"},
		{`priv.namespace on ""`, "started a sandbox or container, in which files can have other names than outside.", "names that hide what they are"},
		{`priv.setuid on ""`, "changed which user it is.", "with those rights"},
		{`priv.capset on ""`, "changed its privileges.", "with those rights"},
		{`priv.escalate on "/usr/bin/newgrp"`, `started "/usr/bin/newgrp", which runs with more rights than you have.`, "with those rights"},
		{`priv.escalate on ""`, "gained rights you do not have.", "with those rights"},
		{`fs.read on ""`, "opened for reading something that could not be named.", "consider replacing it"},
		{"", "did something that could not be named.", "does not undo it"},
	} {
		d := decision.Decision{Reasoning: step(tc.detail), Action: ece.ActionBlock, Verdict: decision.VerdictOutsideEnvelope}
		if got := summarize(d); !strings.HasPrefix(got, "an unknown process "+tc.says) {
			t.Errorf("%q reads %q, want %q", tc.detail, got, tc.says)
		}
		if got := aftermath(d); !strings.Contains(got, tc.after) || !strings.Contains(got, "already happened") {
			t.Errorf("%q is followed by %q, want %q", tc.detail, got, tc.after)
		}
	}
	for _, v := range []decision.Verdict{
		decision.VerdictWithinEnvelope, decision.VerdictOutsideEnvelope, decision.VerdictGrantExceeded,
		decision.VerdictExplicitlyDenied, decision.VerdictConstraintViolation, decision.VerdictIndeterminate,
	} {
		if because[v] == "" {
			t.Errorf("no words for the verdict %s", v)
		}
	}
}
