package policy

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stringNameMahin/ALLSEER/pkg/decision"
	"github.com/stringNameMahin/ALLSEER/pkg/ece"
)

func shipped(t *testing.T) *RuleSet {
	t.Helper()
	rs, err := NewLoader().Load(context.Background(), defaultRuleSetPath)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func weakened(t *testing.T, rs *RuleSet, mode Mode) []string {
	t.Helper()
	e, err := NewEngine(rs)
	if err != nil {
		t.Fatal(err)
	}
	return Weakened(context.Background(), e, mode)
}

func TestTheShippedRulesKeepEverySafeguard(t *testing.T) {
	for _, m := range []Mode{ModeMonitor, ModeWarn, ModeInteractive, ModeEnforce} {
		if got := weakened(t, shipped(t), m); len(got) != 0 {
			t.Errorf("%s: %q", m, got)
		}
	}
}

// Every way of taking a protection away is named, however it is written.
func TestATakenAwaySafeguardIsNamed(t *testing.T) {
	off := func(id string) func(*RuleSet) {
		return func(rs *RuleSet) {
			for i := range rs.Rules {
				if rs.Rules[i].ID == id {
					rs.Rules[i].Enabled = false
					return
				}
			}
			panic("no rule " + id)
		}
	}
	for name, c := range map[string]struct {
		change func(*RuleSet)
		want   string
	}{
		"kernel rule off":      {off("kernel-surface-tampering"), "changing the kernel"},
		"privilege rule off":   {off("privilege-escalation"), "gaining privileges"},
		"sudo rule off":        {off("becoming-another-user"), "becoming another user"},
		"denial rule off":      {off("envelope-explicit-denial"), "what the envelope denies"},
		"egress rule off":      {off("unexpected-network-egress"), "network connection"},
		"socket rule off":      {off("outside-session-service"), "outside the session"},
		"escape rule off":      {off("workspace-escape-write"), "write outside the workspace"},
		"unjudged rule off":    {off("indeterminate-high-risk"), "could not be judged"},
		"nothing by default":   {func(rs *RuleSet) { rs.DefaultAction = ece.ActionAllow }, "what no rule covers"},
		"only in monitor mode": {func(rs *RuleSet) { rs.Rules[0].Modes = []Mode{ModeMonitor} }, "changing the kernel"},
		"softened": {func(rs *RuleSet) {
			for i := range rs.Rules {
				if rs.Rules[i].ID == "envelope-explicit-denial" {
					rs.Rules[i].Action = ece.ActionRequestApproval
				}
			}
		}, "what the envelope denies"},
		"outranked": {func(rs *RuleSet) {
			rs.Rules = append(rs.Rules, Rule{ID: "trust-me", Priority: 5000, Enabled: true, Action: ece.ActionAllow,
				Match: Condition{PathPatterns: []string{"/run/**"}}})
		}, "outside the session"},
	} {
		rs := shipped(t)
		c.change(rs)
		if got := weakened(t, rs, ModeEnforce); len(got) != 1 || !strings.Contains(got[0], c.want) {
			t.Errorf("%s: %q, want only the one about %q", name, got, c.want)
		}
	}
	// Two rules cover this one, so both have to go.
	rs := shipped(t)
	off("credential-access-high-risk")(rs)
	off("high-risk-departure")(rs)
	if got := weakened(t, rs, ModeEnforce); len(got) != 1 || !strings.Contains(got[0], "credential") {
		t.Errorf("credential rules off: %q", got)
	}
	// What holds in one mode is not claimed for another.
	rs = shipped(t)
	rs.Rules[0].Modes = []Mode{ModeEnforce}
	if on, elsewhere := weakened(t, rs, ModeEnforce), weakened(t, rs, ModeInteractive); len(on) != 0 || len(elsewhere) != 1 {
		t.Errorf("a rule for enforce mode only: %q in enforce, %q in interactive", on, elsewhere)
	}
	open := &RuleSet{Name: "open", Version: "1", DefaultAction: ece.ActionAllow}
	if got := weakened(t, open, ModeEnforce); len(got) != len(safeguards) {
		t.Errorf("rules that allow everything keep %d safeguards", len(safeguards)-len(got))
	}
}

// A different rule that does the job is as good as the shipped one.
func TestASafeguardIsJudgedByWhatItDoes(t *testing.T) {
	rs := shipped(t)
	rs.Rules = slices.DeleteFunc(rs.Rules, func(r Rule) bool { return r.ID == "envelope-explicit-denial" })
	rs.Rules = append(rs.Rules, Rule{ID: "mine", Priority: 900, Enabled: true, Action: ece.ActionBlock,
		Match: Condition{Verdicts: []decision.Verdict{decision.VerdictExplicitlyDenied}}})
	if got := weakened(t, rs, ModeEnforce); len(got) != 0 {
		t.Errorf("%q", got)
	}
}

// Two files that differ are two versions, whatever they call themselves.
func TestIdentityFollowsTheFile(t *testing.T) {
	b, err := os.ReadFile(defaultRuleSetPath)
	if err != nil {
		t.Fatal(err)
	}
	a, err := loadString(t, string(b))
	if err != nil {
		t.Fatal(err)
	}
	edited, err := loadString(t, string(b)+"# edited\n")
	if err != nil {
		t.Fatal(err)
	}
	if a.Identity() != shipped(t).Identity() || a.Identity() == edited.Identity() ||
		!strings.HasPrefix(a.Identity(), "default 1 sha256:") || len(a.Digest) != 64 {
		t.Errorf("identities %q and %q", a.Identity(), edited.Identity())
	}
}
