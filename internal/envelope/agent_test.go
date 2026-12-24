package envelope

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/adapter"
	"github.com/stringNameMahin/ALLSEER/internal/intent"
	"github.com/stringNameMahin/ALLSEER/internal/validator"
	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
	"github.com/stringNameMahin/ALLSEER/pkg/ece"
	"github.com/stringNameMahin/ALLSEER/pkg/event"
)

func interactive(t *testing.T, agent *adapter.Profile) *Result {
	t.Helper()
	res, err := RuleGenerator{Limits: Limits{MaxGrants: 64}}.Generate(context.Background(), intent.Unprompted(), observable, Params{
		SessionID: "s-1", WorkspaceRoot: "/home/dev/src/proj", Home: "/home/dev",
		Resolvers: []string{"127.0.0.53"}, Now: time.Unix(1_800_000_000, 0).UTC(), Agent: agent,
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func claude(t *testing.T) *adapter.Profile {
	t.Helper()
	set, err := adapter.Load("../../configs/profiles")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := set.For("claude", "")
	return p
}

// by is the verdict on an operation of a named program.
func by(t *testing.T, env *ece.Envelope, program string, kind capability.Kind, target string, attrs ...string) decision.Verdict {
	t.Helper()
	d, _ := capability.DomainOf(kind)
	obs := capability.Observation{Kind: kind, Domain: d, Target: target, Attributes: map[string]string{}}
	if program != "" {
		obs.Attributes[capability.AttrProgram] = program
	}
	for i := 0; i+1 < len(attrs); i += 2 {
		obs.Attributes[attrs[i]] = attrs[i+1]
	}
	e := &event.Event{Capability: kind, Domain: d, Observation: obs, Result: event.Result{Succeeded: true}}
	r, err := validator.NewValidator().Validate(context.Background(), validator.ValidateRequest{Envelope: env, Event: e})
	if err != nil {
		t.Fatal(err)
	}
	return r.Verdict
}

const (
	inside  = decision.VerdictWithinEnvelope
	beyond  = decision.VerdictGrantExceeded
	refused = decision.VerdictExplicitlyDenied
	unsure  = decision.VerdictIndeterminate

	theAgent = "/home/dev/.local/share/claude/versions/2.1.357"
	aShell   = "/usr/bin/bash"
)

func TestAgentProfileBecomesGrants(t *testing.T) {
	res := interactive(t, claude(t))
	if blocking := validator.BlockingIssues(validator.LintEnvelope(res.Envelope)); len(blocking) > 0 {
		t.Fatalf("the envelope is not admissible: %v", blocking)
	}
	const h, w = "/home/dev/", "/home/dev/src/proj/"
	for _, tc := range []struct {
		name, program string
		kind          capability.Kind
		target        string
		want          decision.Verdict
	}{
		{"its history", theAgent, capability.KindFileWrite, h + ".claude/projects/x/y.jsonl", inside},
		{"its settings file", theAgent, capability.KindFileRename, h + ".claude.json.tmp.12.ab", inside},
		{"clearing its history", theAgent, capability.KindFileDelete, h + ".claude/projects/x/y.jsonl", inside},
		{"closing its history to others", theAgent, capability.KindFileChmod, h + ".claude/projects/x/y.jsonl", inside},
		{"clearing its history by a shell", aShell, capability.KindFileDelete, h + ".claude/projects/x/y.jsonl", beyond},
		{"the user's documents", theAgent, capability.KindFileDelete, h + "Documents/thesis.odt", beyond},
		{"its history by a shell", aShell, capability.KindFileWrite, h + ".claude/projects/x/y.jsonl", beyond},
		{"its tool servers by a shell", aShell, capability.KindFileCreate, h + ".claude.json", beyond},
		{"its tool servers by nobody known", "", capability.KindFileCreate, h + ".claude.json", unsure},
		{"reading its history by a shell", aShell, capability.KindFileRead, h + ".claude/projects/x/y.jsonl", inside},
		{"a shell's snapshot", aShell, capability.KindFileCreate, h + ".claude/shell-snapshots/s.sh", inside},
		{"its helper", aShell, capability.KindProcessExec, h + ".claude/rm-guard/a/rm", inside},
		{"itself", aShell, capability.KindProcessExec, theAgent, inside},
		{"replacing itself", theAgent, capability.KindFileCreate, h + ".local/share/claude/versions/2.1.358", beyond},

		{"its sign-in", theAgent, capability.KindFileRead, h + ".claude/.credentials.json", inside},
		{"renewing its sign-in", theAgent, capability.KindFileCreate, h + ".claude/.credentials.json.tmp", inside},
		{"its sign-in by another program", "/usr/bin/cat", capability.KindFileRead, h + ".claude/.credentials.json", beyond},
		{"its sign-in by nobody known", "", capability.KindFileRead, h + ".claude/.credentials.json", unsure},
		{"its sign-in by a helper anyone can write", h + ".claude/rm-guard/a/rm", capability.KindFileRead, h + ".claude/.credentials.json", beyond},

		{"hooks", theAgent, capability.KindFileCreate, h + ".claude/settings.json", beyond},
		{"a skill", theAgent, capability.KindFileCreate, h + ".claude/skills/x/SKILL.md", beyond},
		{"a plugin", theAgent, capability.KindFileCreate, h + ".claude/plugins/cache/x/hook.sh", beyond},
		{"instructions for every project", theAgent, capability.KindFileCreate, h + ".claude/CLAUDE.md", beyond},
		{"reading its hooks", theAgent, capability.KindFileRead, h + ".claude/settings.json", inside},

		{"instructions above the workspace", theAgent, capability.KindFileRead, h + "src/CLAUDE.md", inside},
		{"another project above the workspace", theAgent, capability.KindFileRead, h + "src/other/secret.txt", beyond},
		{"looking for the project's root", theAgent, capability.KindFileRead, h + "src", inside},
		{"looking in the home directory", theAgent, capability.KindFileRead, "/home/dev", inside},

		{"its service", "", capability.KindNetConnect, "160.79.104.10:443", inside},
		{"its service over v6", "", capability.KindNetConnect, "[2607:6bc0::10]:443", inside},
		{"its service on another port", "", capability.KindNetConnect, "160.79.104.10:80", beyond},
		{"next to its service", "", capability.KindNetConnect, "160.79.106.10:443", beyond},
		{"anywhere else", "", capability.KindNetConnect, "203.0.113.9:443", beyond},
		{"the resolver", "", capability.KindNetConnect, "127.0.0.53:53", inside},
		{"another resolver", "", capability.KindNetConnect, "203.0.113.9:53", beyond},

		{"a key", theAgent, capability.KindFileRead, h + ".ssh/id_ed25519", refused},
		{"the GitHub sign-in", "/usr/bin/gh", capability.KindFileRead, h + ".config/gh/hosts.yml", beyond},
		{"a startup file", theAgent, capability.KindFileWrite, h + ".bashrc", refused},
		{"the project", theAgent, capability.KindFileWrite, w + "main.go", inside},
		{"a workflow the user may have asked for", theAgent, capability.KindFileWrite, w + ".github/workflows/ci.yml", inside},
		{"a git hook", theAgent, capability.KindFileCreate, w + ".git/hooks/pre-commit", refused},
	} {
		if got := by(t, res.Envelope, tc.program, tc.kind, tc.target); got != tc.want {
			t.Errorf("%s: %s on %s by %q is %s, want %s", tc.name, tc.kind, tc.target, tc.program, got, tc.want)
		}
	}
	shown := ""
	for _, g := range res.Envelope.Grants {
		shown += DescribeSelector(g.Selector) + " " + g.Rationale + "\n"
	}
	for _, want := range []string{"only by /home/dev/.local/bin/claude", "Claude Code's own service, api.anthropic.com", "160.79.104.0/23"} {
		if !strings.Contains(shown, want) {
			t.Errorf("the approver is not shown %q:\n%s", want, shown)
		}
	}
}

// Without a profile the same session gets the workspace and nothing of the
// agent's, and without a task nothing it would have implied.
func TestUnknownAgentWithoutATask(t *testing.T) {
	env := interactive(t, nil).Envelope
	for target, kind := range map[string]capability.Kind{
		"/home/dev/.claude.json":                           capability.KindFileWrite,
		"/home/dev/.claude/.credentials.json":              capability.KindFileRead,
		"160.79.104.10:443":                                capability.KindNetConnect,
		"127.0.0.53:53":                                    capability.KindNetConnect,
		"/home/dev/src/CLAUDE.md":                          capability.KindFileRead,
		"/home/dev/.local/share/claude/versions/2.1.357/x": capability.KindProcessExec,
	} {
		if got := by(t, env, theAgent, kind, target); got != beyond {
			t.Errorf("%s on %s is %s, want %s", kind, target, got, beyond)
		}
	}
	if got := by(t, env, aShell, capability.KindFileWrite, "/home/dev/src/proj/main.go"); got != inside {
		t.Errorf("writing in the workspace is %s", got)
	}
	if env.Intent.TaskType != intent.TaskTypeInteractive || env.Intent.Confidence != 1 {
		t.Errorf("intent %+v", env.Intent)
	}
}

// A lookup that finds several addresses points a UDP socket at port 0 of each.
// That is covered, and covers nothing else.
func TestChoosingAnAddressIsCovered(t *testing.T) {
	env := interactive(t, nil).Envelope
	for _, tc := range []struct {
		target, protocol string
		want             decision.Verdict
	}{
		{"203.0.113.9:0", "udp", inside}, {"[2001:db8::1]:0", "udp", inside},
		{"203.0.113.9:0", "tcp", beyond}, {"203.0.113.9:0", "icmp", beyond},
		{"203.0.113.9:53", "udp", beyond}, {"203.0.113.9:443", "udp", beyond},
		{"203.0.113.9", "", unsure},
	} {
		var attrs []string
		if tc.protocol != "" {
			attrs = []string{capability.AttrProtocol, tc.protocol}
		}
		if got := by(t, env, "", capability.KindNetConnect, tc.target, attrs...); got != tc.want {
			t.Errorf("%s to %s is %s, want %s", tc.protocol, tc.target, got, tc.want)
		}
	}
}

// A profile without programs has nobody to give its state to.
func TestStateNeedsAProgram(t *testing.T) {
	env := interactive(t, &adapter.Profile{Name: "x", Title: "X", State: []string{".x/**"}, SignIn: []string{".y"}}).Envelope
	for _, g := range env.Grants {
		for _, p := range g.Selector.PathPatterns {
			if g.Kind != capability.KindFileRead && strings.Contains(p, ".x/") || strings.HasSuffix(p, "/.y") {
				t.Errorf("%s is granted to everyone: %+v", p, g)
			}
		}
	}
}
