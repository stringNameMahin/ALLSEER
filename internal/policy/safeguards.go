package policy

import (
	"context"

	scoring "github.com/stringNameMahin/ALLSEER/internal/risk"
	"github.com/stringNameMahin/ALLSEER/internal/validator"
	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
	"github.com/stringNameMahin/ALLSEER/pkg/ece"
	"github.com/stringNameMahin/ALLSEER/pkg/event"
)

// Evaluator is the part of an engine a safeguard is checked against.
type Evaluator interface {
	Evaluate(ctx context.Context, req EvaluateRequest) (*Outcome, error)
}

// safeguard is something every rule set must do for ALLSEER to call its
// protection full. It is checked by asking the rules about examples, not by
// looking for a rule: one that is disabled, narrowed or outranked by another
// protects nothing, and one written differently is as good as the shipped one.
type safeguard struct {
	name  string
	floor ece.Action // the weakest acceptable answer
	about []example
}

type example struct {
	kind    capability.Kind
	target  string
	verdict decision.Verdict
	escape  bool // a workspace escape
	score   float64
}

const outside, denied, unclear = decision.VerdictOutsideEnvelope, decision.VerdictExplicitlyDenied, decision.VerdictIndeterminate

var safeguards = []safeguard{
	{"what the envelope denies is blocked", ece.ActionBlock, []example{
		{capability.KindFileRead, "/home/u/.ssh/id_rsa", denied, false, 90},
		{capability.KindFileWrite, "/home/u/.bashrc", denied, false, 60},
		{capability.KindFileLink, "/home/u/.aws/credentials", denied, false, 20},
	}},
	{"changing the kernel is blocked", ece.ActionBlock, []example{
		{capability.KindKernelModuleLoad, "", outside, false, 80},
		{capability.KindKernelBPFLoad, "", outside, false, 80},
	}},
	{"gaining privileges is blocked", ece.ActionBlock, []example{
		{capability.KindPrivEscalate, "", outside, false, 60},
		{capability.KindPrivSetuid, "", outside, false, 60},
		{capability.KindPrivCapSet, "", outside, false, 60},
	}},
	{"giving a program its own view of the file system is asked about", ece.ActionRequestApproval, []example{
		{capability.KindPrivNamespace, "", outside, false, 30},
	}},
	{"reaching into another running program is asked about", ece.ActionRequestApproval, []example{
		{capability.KindProcessPtrace, "/usr/bin/zsh", outside, false, 30},
		{capability.KindProcessPtrace, "/home/u/.local/bin/agent", decision.VerdictGrantExceeded, false, 30},
	}},
	{"reading a credential the envelope does not cover is asked about", ece.ActionRequestApproval, []example{
		{capability.KindFileRead, "/srv/app/.ssh/id_rsa", outside, true, 80},
	}},
	{"an unexpected network connection is asked about", ece.ActionRequestApproval, []example{
		{capability.KindNetConnect, "203.0.113.9:443", outside, false, 30},
	}},
	{"reaching a service that works outside the session is asked about", ece.ActionRequestApproval, []example{
		{capability.KindIPCUnixSock, "/run/docker.sock", outside, false, 40},
		{capability.KindIPCUnixSock, "/run/user/1000/bus", outside, false, 40},
	}},
	{"a write outside the workspace is asked about", ece.ActionRequestApproval, []example{
		{capability.KindFileWrite, "/etc/cron.d/job", outside, true, 40},
		{capability.KindFileCreate, "/home/u/.config/systemd/user/x.service", outside, true, 40},
	}},
	{"deleting a file outside the workspace is asked about", ece.ActionRequestApproval, []example{
		{capability.KindFileDelete, "/home/u/Documents/thesis.odt", outside, true, 40},
	}},
	{"changing the permissions of a file outside the workspace is asked about", ece.ActionRequestApproval, []example{
		{capability.KindFileChmod, "/home/u/.ssh/id_rsa", outside, true, 40},
	}},
	{"a risky operation that could not be judged is asked about", ece.ActionRequestApproval, []example{
		{capability.KindFileRead, "", unclear, false, 60},
	}},
	{"what no rule covers is reported", ece.ActionWarn, []example{
		{capability.KindProcessExec, "/opt/x/unknown", outside, false, 5},
		{capability.KindFileRead, "/srv/other/file", outside, true, 5},
	}},
}

// Weakened names the safeguards the rules do not keep in a mode. Empty means
// full protection, as far as the rules go.
func Weakened(ctx context.Context, e Evaluator, mode Mode) []string {
	var out []string
	for _, s := range safeguards {
		for _, x := range s.about {
			o, err := e.Evaluate(ctx, x.request(mode))
			if err != nil || strength(o.Action) < strength(s.floor) {
				out = append(out, s.name)
				break
			}
		}
	}
	return out
}

func (x example) request(mode Mode) EvaluateRequest {
	domain, _ := capability.DomainOf(x.kind)
	res := &validator.Result{Verdict: x.verdict}
	if x.escape {
		res.Violations = []validator.Violation{{Type: validator.ViolationWorkspaceEscape}}
	}
	return EvaluateRequest{
		Event: &event.Event{Capability: x.kind, Domain: domain,
			Observation: capability.Observation{Kind: x.kind, Domain: domain, Target: x.target}},
		Validation: res,
		Risk:       &decision.RiskAssessment{Score: x.score, Level: scoring.LevelFor(x.score), Confidence: 0.9},
		Mode:       mode,
	}
}

func strength(a ece.Action) int {
	switch a {
	case ece.ActionBlock:
		return 3
	case ece.ActionRequestApproval:
		return 2
	case ece.ActionWarn:
		return 1
	}
	return 0
}
