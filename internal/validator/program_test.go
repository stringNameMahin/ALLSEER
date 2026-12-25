package validator

import (
	"slices"
	"strings"
	"testing"
	"time"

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

// Giving a privilege up needs no grant, before or after the approval runs out.
// A denial still holds, and what gained something is judged like anything else.
func TestPrivilegeCallsAreJudgedByWhatTheyGain(t *testing.T) {
	call := func(effect event.PrivEffect) *event.Event {
		return &event.Event{Capability: capability.KindPrivCapSet, Domain: capability.DomainPrivilege,
			Privil:      &event.PrivPayload{Operation: "capset", Effect: effect},
			Observation: capability.Observation{Kind: capability.KindPrivCapSet, Domain: capability.DomainPrivilege}}
	}
	expired, denied := envelope(nil, nil), envelope(nil, []capability.Grant{{Kind: capability.KindPrivCapSet, Domain: capability.DomainPrivilege}})
	expired.ExpiresAt = time.Unix(1, 0)
	for _, tc := range []struct {
		name      string
		env       *ece.Envelope
		effect    event.PrivEffect
		verdict   decision.Verdict
		violation ViolationType
	}{
		{"given up", envelope(nil, nil), event.PrivNoGain, decision.VerdictWithinEnvelope, ""},
		{"given up after the approval", expired, event.PrivNoGain, decision.VerdictWithinEnvelope, ""},
		{"given up where denied", denied, event.PrivNoGain, decision.VerdictExplicitlyDenied, ViolationExplicitDenial},
		{"refused", envelope(nil, nil), event.PrivRefused, decision.VerdictOutsideEnvelope, ViolationPrivilegeRefused},
		{"gained", envelope(nil, nil), event.PrivGained, decision.VerdictOutsideEnvelope, ViolationUngrantedCapability},
		{"not known", envelope(nil, nil), event.PrivUnknown, decision.VerdictOutsideEnvelope, ViolationUngrantedCapability},
	} {
		res := validate(t, tc.env, call(tc.effect), nil)
		if res.Verdict != tc.verdict || (tc.violation == "") != (len(res.Violations) == 0) || tc.violation != "" && !hasViolation(res, tc.violation) {
			t.Errorf("%s: %s with %+v, want %s and %q", tc.name, res.Verdict, res.Violations, tc.verdict, tc.violation)
		}
	}
}

// A program that gets more from its file than its user has is told apart from
// every other gain, by name, and a grant or an expired approval changes neither.
func TestAProgramThatRunsWithMoreThanItsUserIsNamed(t *testing.T) {
	start := func(operation string, effect event.PrivEffect) *event.Event {
		return &event.Event{Capability: capability.KindPrivEscalate, Domain: capability.DomainPrivilege,
			Privil:  &event.PrivPayload{Operation: operation, Effect: effect},
			Process: event.Process{Executable: "/usr/bin/newgrp"}}
	}
	grant := []capability.Grant{{Kind: capability.KindPrivEscalate, Domain: capability.DomainPrivilege}}
	expired := envelope(nil, nil)
	expired.ExpiresAt = time.Unix(1, 0)
	for _, tc := range []struct {
		name    string
		env     *ece.Envelope
		ev      *event.Event
		verdict decision.Verdict
		want    []ViolationType
	}{
		{"started", envelope(nil, nil), start(event.PrivOpExec, event.PrivGained), decision.VerdictOutsideEnvelope, []ViolationType{ViolationPrivilegedProgram}},
		{"started later", expired, start(event.PrivOpExec, event.PrivGained), decision.VerdictOutsideEnvelope, []ViolationType{ViolationEnvelopeExpired, ViolationPrivilegedProgram}},
		{"granted", envelope(grant, nil), start(event.PrivOpExec, event.PrivGained), decision.VerdictWithinEnvelope, nil},
		{"with nothing extra", envelope(nil, nil), start(event.PrivOpExec, event.PrivNoGain), decision.VerdictWithinEnvelope, nil},
		{"gained otherwise", envelope(nil, nil), start("commit_creds", event.PrivGained), decision.VerdictOutsideEnvelope, []ViolationType{ViolationUngrantedCapability}},
	} {
		res := validate(t, tc.env, tc.ev, nil)
		var got []ViolationType
		for _, v := range res.Violations {
			got = append(got, v.Type)
			if v.Type == ViolationPrivilegedProgram && v.Observed != "/usr/bin/newgrp" {
				t.Errorf("%s: observed %q", tc.name, v.Observed)
			}
		}
		if res.Verdict != tc.verdict || !slices.Equal(got, tc.want) {
			t.Errorf("%s: %s with %q, want %s with %q", tc.name, res.Verdict, got, tc.verdict, tc.want)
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
