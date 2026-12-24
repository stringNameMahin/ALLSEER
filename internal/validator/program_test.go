package validator

import (
	"strings"
	"testing"

	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
	"github.com/stringNameMahin/ALLSEER/pkg/ece"
	"github.com/stringNameMahin/ALLSEER/pkg/event"
)

// private grants a file to one program, and another file to every program.
func private() *ece.Envelope {
	own := pathGrantOf(capability.KindFileRead, "/home/u/.tool/token")
	own.Selector.PathPatterns = append(own.Selector.PathPatterns, "/home/u/.tool/log/token")
	own.Selector.Executables = []string{"/home/u/.local/bin/tool", "/home/u/.local/share/tool/**"}
	env := envelope([]capability.Grant{pathGrantOf(capability.KindFileRead, "/home/u/.tool/log/**"), own}, nil)
	env.Constraints.WorkspaceRoot = "/ws"
	return env
}

func byProgram(program, path string) *event.Event {
	e := fileEvent(capability.KindFileRead, path)
	e.Process.Executable = program
	return e
}

// A file granted to one program is neither covered nor forgotten when another
// uses it: the finding says so, whether or not the program is known.
func TestAFileGrantedToOtherPrograms(t *testing.T) {
	for _, tc := range []struct {
		name, program, path string
		verdict             decision.Verdict
		other               bool
	}{
		{"the program itself", "/home/u/.local/bin/tool", "/home/u/.tool/token", decision.VerdictWithinEnvelope, false},
		{"one of its versions", "/home/u/.local/share/tool/1.2/tool", "/home/u/.tool/token", decision.VerdictWithinEnvelope, false},
		{"another program", "/usr/bin/cat", "/home/u/.tool/token", decision.VerdictGrantExceeded, true},
		{"a program of the same name elsewhere", "/tmp/.local/bin/tool", "/home/u/.tool/token", decision.VerdictGrantExceeded, true},
		{"a program replaced since", "/home/u/.local/bin/tool (deleted)", "/home/u/.tool/token", decision.VerdictGrantExceeded, true},
		{"an unknown program", "", "/home/u/.tool/token", decision.VerdictIndeterminate, true},
		{"another program where everything is granted", "/usr/bin/cat", "/home/u/.tool/log/token", decision.VerdictGrantExceeded, true},
		{"an unknown program where everything is granted", "", "/home/u/.tool/log/token", decision.VerdictIndeterminate, true},
		{"the program where everything is granted", "/home/u/.local/bin/tool", "/home/u/.tool/log/token", decision.VerdictWithinEnvelope, false},
		{"a file for everyone", "/usr/bin/cat", "/home/u/.tool/log/1", decision.VerdictWithinEnvelope, false},
		{"a file for everyone, by an unknown program", "", "/home/u/.tool/log/1", decision.VerdictWithinEnvelope, false},
		{"a file for nobody", "/usr/bin/cat", "/home/u/.tool/other", decision.VerdictGrantExceeded, false},
		{"a file for nobody, by the program", "/home/u/.local/bin/tool", "/home/u/.tool/other", decision.VerdictGrantExceeded, false},
	} {
		res := validate(t, private(), byProgram(tc.program, tc.path), nil)
		if res.Verdict != tc.verdict || hasViolation(res, ViolationOtherProgram) != tc.other {
			t.Errorf("%s: %s with %+v, want %s and other_program %v", tc.name, res.Verdict, res.Violations, tc.verdict, tc.other)
		}
		if last := res.Reasoning[len(res.Reasoning)-1]; tc.other && tc.program != "" && !strings.Contains(last.Detail, tc.program) {
			t.Errorf("%s: the reasoning does not name the program: %+v", tc.name, res.Reasoning)
		}
	}
}

// Port zero is a destination only for UDP, where a name lookup uses it.
func TestPortZero(t *testing.T) {
	grant := func(protocols ...string) capability.Grant {
		return capability.Grant{Kind: capability.KindNetConnect, Domain: capability.DomainNetwork,
			Selector: capability.Selector{Hosts: []string{"0.0.0.0/0"}, Ports: []int{0}, Protocols: protocols}}
	}
	for _, tc := range []struct {
		name   string
		grant  capability.Grant
		issues int
	}{{"udp", grant("udp"), 0}, {"tcp", grant("tcp"), 1}, {"no protocol", grant(), 1}} {
		if got := LintEnvelope(envelope([]capability.Grant{tc.grant}, nil)); len(got) != tc.issues {
			t.Errorf("%s: %+v, want %d issues", tc.name, got, tc.issues)
		}
	}
}

// Two programs that are each given the same file do not lock each other out.
func TestAFileGrantedToTwoPrograms(t *testing.T) {
	var grants []capability.Grant
	for _, p := range []string{"/bin/one", "/bin/two"} {
		g := pathGrantOf(capability.KindFileRead, "/x")
		g.Selector.Executables = []string{p}
		grants = append(grants, g)
	}
	for program, want := range map[string]decision.Verdict{
		"/bin/one": decision.VerdictWithinEnvelope, "/bin/two": decision.VerdictWithinEnvelope, "/bin/three": decision.VerdictGrantExceeded,
	} {
		if res := validate(t, envelope(grants, nil), byProgram(program, "/x"), nil); res.Verdict != want {
			t.Errorf("%s: %s, want %s", program, res.Verdict, want)
		}
	}
}
