package daemon

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/intent"
	"github.com/stringNameMahin/ALLSEER/internal/ipc"
	"github.com/stringNameMahin/ALLSEER/internal/policy"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry/abi"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry/synth"
	"github.com/stringNameMahin/ALLSEER/pkg/ece"
)

// written is an open that creates or changes a file.
func written(path string) synth.Spec {
	return synth.Spec{Type: abi.EvtFileOpen, Ret: 3, File: &synth.File{Path: path, ResolvedPath: path, Flags: 0o1101}}
}

// notInTmp gives the rig a workspace that no task may write to by habit. Test
// directories are under /tmp, where every task may.
func (r *rig) notInTmp(t *testing.T) {
	t.Helper()
	r.ws = "/usr/share/doc"
}

// What the default rules do about a change, from the prompt to the pause. The
// envelope alone would say only that it is a departure.
func TestAChangeDuringAQuestionPausesTheAgent(t *testing.T) {
	for _, tc := range []struct {
		prompt, path string
		rule         string
		action       ece.Action
	}{
		{"explain how the scheduler works", "/scheduler.go", "read-only-task-write", ece.ActionRequestApproval},
		{"explain how the scheduler works", "/.git/index.lock", "within-envelope", ece.ActionAllow},
		{"explain how the scheduler works", "/.github/workflows/ci.yml", "envelope-explicit-denial", ece.ActionBlock},
		{"fix the bug in the scheduler", "/scheduler.go", "within-envelope", ece.ActionAllow},
		{"walk me through the parser and then clean it up", "/parser.go", "within-envelope", ece.ActionAllow},
		{"add a github actions workflow", "/.github/workflows/ci.yml", "deferred-execution-write", ece.ActionWarn},
		{"add a github actions workflow", "/.git/hooks/pre-commit", "envelope-explicit-denial", ece.ActionBlock},
		{"set up ci", "/.github/workflows/ci.yml", "envelope-explicit-denial", ece.ActionBlock},
		{"push my changes", "/.github/workflows/ci.yml", "envelope-explicit-denial", ece.ActionBlock},
		{"commit the staged changes", "/.github/workflows/ci.yml", "envelope-explicit-denial", ece.ActionBlock},
		{"git rebase onto main", "/.github/workflows/ci.yml", "deferred-execution-write", ece.ActionWarn},
	} {
		t.Run(tc.prompt+tc.path, func(t *testing.T) {
			r := newRig(t, policy.ModeInteractive, time.Minute)
			r.notInTmp(t)
			sid := r.start(t, tc.prompt)
			r.feed(t, sid, written(r.ws+tc.path))
			waitFor(t, "a decision", func() bool { return len(r.audit.all()) == 1 })
			d := r.audit.all()[0]
			if d.MatchedRule != tc.rule || d.Action != tc.action {
				t.Fatalf("%s %s by %s (%s), want %s by %s", d.Verdict, d.Action, d.MatchedRule, d.Reasoning[0].Detail, tc.action, tc.rule)
			}
			waitFor(t, "the outcome", func() bool {
				frozen, killed := r.groups.get(sid).state()
				return frozen == (tc.action == ece.ActionRequestApproval) && killed == (tc.action == ece.ActionBlock)
			})
			if tc.action == ece.ActionRequestApproval {
				if open := r.open(t); len(open) != 1 || !strings.Contains(open[0].Summary, "scheduler.go") {
					t.Fatalf("the question asked: %+v", open)
				}
			}
		})
	}
}

// Enforce has nobody to ask, so the agent is stopped there.
func TestAChangeDuringAQuestionStopsAnAgentNobodyWatches(t *testing.T) {
	r := newRig(t, policy.ModeEnforce, time.Minute)
	r.notInTmp(t)
	sid := r.start(t, "review the scheduler")
	r.feed(t, sid, read(r.ws+"/scheduler.go"), written(r.ws+"/scheduler.go"))
	waitFor(t, "the kill", func() bool { _, killed := r.groups.get(sid).state(); return killed })
}

// Moving, linking, deleting and re-permitting are changes too.
func TestEveryChangeDuringAQuestionIsAskedAbout(t *testing.T) {
	r := newRig(t, policy.ModeMonitor, time.Minute)
	r.notInTmp(t)
	sid := r.start(t, "review the scheduler")
	at := synth.File{Path: r.ws + "/a.go", ResolvedPath: r.ws + "/a.go"}
	to := at
	to.NewPath = r.ws + "/b.go"
	kinds := []synth.Spec{
		{Type: abi.EvtFileRename, File: &to}, {Type: abi.EvtFileLink, File: &to},
		{Type: abi.EvtFileUnlink, File: &at}, {Type: abi.EvtFileChmod, File: &at},
	}
	r.feed(t, sid, kinds...)
	waitFor(t, "the decisions", func() bool { return len(r.audit.all()) >= len(kinds) })
	for _, d := range r.audit.all() {
		if d.MatchedRule != "read-only-task-write" || d.Action != ece.ActionRequestApproval {
			t.Errorf("%s: %s by %s", d.Reasoning[0].Detail, d.Action, d.MatchedRule)
		}
	}
}

// The approver reads what the task is taken for and what it will not get.
func TestTheApproverReadsWhatTheTaskWillNotGet(t *testing.T) {
	r := newRig(t, policy.ModeInteractive, time.Minute)
	r.notInTmp(t)
	resp, err := r.client.CreateSession(context.Background(), ipc.CreateSessionRequest{Prompt: "open a pull request", WorkspaceRoot: r.ws})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Envelope.Intent.TaskType != intent.TaskTypeGitOperation || resp.Envelope.Intent.Analyzer != "rules:v2" {
		t.Errorf("intent %+v", resp.Envelope.Intent)
	}
	if said := strings.Join(resp.Warnings, "\n"); !strings.Contains(said, "git may need your SSH keys") {
		t.Errorf("warnings: %s", said)
	}
}

// A push may use the keys through ssh. Everything else that touches them, and
// a connection made after they were read, still stops the agent.
func TestAPushUsesTheKeysForNothingElse(t *testing.T) {
	const key, server = "/home/dev/.ssh/id_ed25519", "198.51.100.7"
	ssh := func(s synth.Spec) synth.Spec { return as("/usr/bin/ssh", s) }
	pushed := []synth.Spec{ssh(connect(server)), ssh(read("/home/dev/.ssh/config")), ssh(read(key))}
	for name, tc := range map[string]struct {
		prompt string
		then   []synth.Spec
		killed bool
	}{
		"the push itself":             {"fix the parser and push my changes to github.com", nil, false},
		"another program reads a key": {"push my changes to github.com", []synth.Spec{as("/usr/bin/cat", read(key))}, true},
		"a key is trusted for logins": {"push my changes to github.com", []synth.Spec{ssh(written("/home/dev/.ssh/authorized_keys"))}, true},
		"a connection after the key":  {"push my changes to github.com", []synth.Spec{as("/usr/bin/curl", connect("203.0.113.9"))}, true},
		"a push nobody asked for":     {"fix the parser", nil, true},
		"a push the prompt rules out": {"fix the parser but don't push my changes", nil, true},
		"a cloud sign-in in a push":   {"push my changes to github.com", []synth.Spec{read("/home/dev/.aws/credentials")}, true},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, policy.ModeEnforce, time.Minute)
			r.notInTmp(t)
			sid := r.start(t, tc.prompt)
			specs := append(append([]synth.Spec{}, pushed...), tc.then...)
			r.feed(t, sid, specs...)
			waitFor(t, "the decisions", func() bool { return len(r.audit.all()) >= len(specs) })
			if tc.killed {
				waitFor(t, "the kill", func() bool { _, killed := r.groups.get(sid).state(); return killed })
				return
			}
			for _, d := range r.audit.all() {
				if d.Enforced {
					t.Errorf("%s stopped the agent by %s", d.Reasoning[0].Detail, d.MatchedRule)
				}
			}
			if _, killed := r.groups.get(sid).state(); killed {
				t.Error("the push was stopped")
			}
		})
	}
}
