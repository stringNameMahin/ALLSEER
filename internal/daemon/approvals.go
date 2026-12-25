package daemon

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/session"
	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
)

// approvals holds requests for decisions a frozen session is waiting on.
//
// A session stays frozen until every open request for it is answered. Any
// denial, and any timeout, kills the session's tree.
//
// Requests are opened and answered on the dispatch goroutine. Freezing a
// session and thawing it are decided from the same state, so an answer cannot
// thaw a session that a newer request has just reported as frozen.
type approvals struct {
	d *Daemon

	mu      sync.Mutex
	pending map[string]*pendingApproval
	subs    map[int]chan decision.ApprovalRequest
	nextSub int
	seq     uint64
}

type pendingApproval struct {
	req   decision.ApprovalRequest
	timer *time.Timer
}

func newApprovals(d *Daemon) *approvals {
	return &approvals{d: d, pending: map[string]*pendingApproval{},
		subs: map[int]chan decision.ApprovalRequest{}}
}

// open asks for approval. Must run on the loop.
func (a *approvals) open(dec decision.Decision) {
	now := a.d.now()
	a.mu.Lock()
	a.seq++
	id := fmt.Sprintf("apr-%s-%d", dec.SessionID, a.seq)
	req := decision.ApprovalRequest{
		ID:        id,
		SessionID: dec.SessionID,
		Decision:  dec,
		CreatedAt: now,
		Deadline:  now.Add(a.d.cfg.Policy.ApprovalTimeout),
		Summary:   summarize(dec),
	}
	p := &pendingApproval{req: req}
	p.timer = time.AfterFunc(a.d.cfg.Policy.ApprovalTimeout, func() { a.timeout(id) })
	a.pending[id] = p
	subs := make([]chan decision.ApprovalRequest, 0, len(a.subs))
	for _, ch := range a.subs {
		subs = append(subs, ch)
	}
	a.mu.Unlock()

	for _, ch := range subs {
		select {
		case ch <- req:
		default:
		}
	}
	a.d.log.Warn("approval requested; session frozen", "session", dec.SessionID, "request", id, "summary", req.Summary)
}

// did says what an operation was, in words. The ones not listed are named by
// their capability.
var did = map[capability.Kind]string{
	capability.KindFileRead:    "opened for reading",
	capability.KindFileWrite:   "opened for writing",
	capability.KindFileCreate:  "created or opened for writing",
	capability.KindFileRename:  "moved",
	capability.KindFileLink:    "linked to",
	capability.KindFileDelete:  "deleted",
	capability.KindFileChmod:   "changed the permissions of",
	capability.KindProcessExec: "started",
	capability.KindNetConnect:  "connected to",
	capability.KindIPCUnixSock: "connected to the local service",

	capability.KindProcessPtrace: "reached into the running program",
}

// didAlone is for operations that act on nothing with a name.
var didAlone = map[capability.Kind]string{
	capability.KindPrivEscalate:  "gained rights you do not have",
	capability.KindPrivSetuid:    "changed which user it is",
	capability.KindPrivCapSet:    "changed its privileges",
	capability.KindPrivNamespace: "started a sandbox or container, in which files can have other names than outside",
}

// nameless is a target the validator had no name for, as it quotes it.
const nameless = `""`

var because = map[decision.Verdict]string{
	decision.VerdictOutsideEnvelope:     "The approved envelope does not cover it",
	decision.VerdictGrantExceeded:       "The approved envelope does not cover it",
	decision.VerdictExplicitlyDenied:    "The approved envelope forbids it",
	decision.VerdictConstraintViolation: "The approval has run out",
	decision.VerdictIndeterminate:       "It could not be fully judged",
	decision.VerdictWithinEnvelope:      "The rules ask about it",
}

// observed reads the operation and its quoted target back from the validator's
// first step.
func observed(d decision.Decision) (capability.Kind, string) {
	for _, r := range d.Reasoning {
		if r.Stage != "validator" {
			continue
		}
		if kind, target, ok := strings.Cut(r.Detail, " on "); ok && capability.Known(capability.Kind(kind)) {
			return capability.Kind(kind), target
		}
	}
	return "", ""
}

// summarize says who did what and why it was stopped, in the order a person
// deciding quickly needs it. It has already happened: the answer is about
// whether the agent goes on.
func summarize(d decision.Decision) string {
	kind, target := observed(d)
	what := "did something that could not be named"
	if kind != "" {
		verb := did[kind]
		if verb == "" {
			verb = "used " + string(kind) + " on"
		}
		thing := target
		if target == nameless {
			thing = "something that could not be named"
		}
		what = verb + " " + thing
		if alone := didAlone[kind]; alone != "" {
			what = alone
		}
		if kind == capability.KindPrivEscalate && target != nameless {
			what = "started " + target + ", which runs with more rights than you have"
		}
	}
	return fmt.Sprintf("%s %s. %s (rule %s, risk %.0f, %s).",
		d.Process, what, because[d.Verdict], d.MatchedRule, d.Risk.Score, d.Risk.Level)
}

// aftermath says what is left to do about the operation an agent was stopped
// for. Stopping the agent does not undo it.
func aftermath(d decision.Decision) string {
	kind, _ := observed(d)
	switch kind {
	case capability.KindFileWrite, capability.KindFileCreate, capability.KindFileRename, capability.KindFileLink:
		return "It had already happened: check that file before anything uses it."
	case capability.KindFileDelete:
		return "It had already happened, and other files may have gone with it: restore what you need from a backup or version control."
	case capability.KindFileChmod:
		return "It had already happened: check who can read, change or run that file now."
	case capability.KindFileRead:
		return "It had already happened: if the file holds a credential, consider replacing it."
	case capability.KindPrivNamespace:
		return "It had already happened: files used inside it may be recorded under names that hide what they are."
	case capability.KindPrivEscalate, capability.KindPrivSetuid, capability.KindPrivCapSet:
		return "It had already happened: something may have been done with those rights."
	case capability.KindProcessPtrace:
		return "It had already happened: that program may no longer be running only its own code, so close and restart it."
	case capability.KindNetConnect, capability.KindIPCUnixSock:
		return "It had already happened: something may have been sent."
	}
	return "It had already happened, and stopping the agent does not undo it."
}

func (a *approvals) list(owner func(sid string) bool) []decision.ApprovalRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []decision.ApprovalRequest
	for _, p := range a.pending {
		if owner(p.req.SessionID) {
			out = append(out, p.req)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (a *approvals) sessionOf(id string) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	p, ok := a.pending[id]
	if !ok {
		return "", false
	}
	return p.req.SessionID, true
}

// timeout denies a request nobody answered. There is no setting that approves
// one: an agent left alone would then pass every request by waiting.
func (a *approvals) timeout(id string) {
	a.d.later(func() {
		err := a.resolve(context.Background(), decision.ApprovalResponse{
			RequestID: id, RespondedBy: "timeout", RespondedAt: a.d.now(), TimedOut: true,
		})
		if err != nil && !errors.Is(err, errNotPending) {
			a.d.log.Error("approval timeout", "request", id, "err", err)
		}
	})
}

// errNotPending means a request was answered, timed out, or lost its session
// before this answer arrived.
var errNotPending = errors.New("is no longer pending: it was already answered, timed out, or its session ended")

// resolve answers a request. A nil error means the answer took effect. Must
// run on the loop.
func (a *approvals) resolve(ctx context.Context, resp decision.ApprovalResponse) error {
	a.mu.Lock()
	p, ok := a.pending[resp.RequestID]
	if !ok {
		a.mu.Unlock()
		return fmt.Errorf("approval %s %w", resp.RequestID, errNotPending)
	}
	p.timer.Stop()
	delete(a.pending, resp.RequestID)
	sid := p.req.SessionID
	remaining := 0
	for _, q := range a.pending {
		if q.req.SessionID == sid {
			remaining++
		}
	}
	a.mu.Unlock()

	a.d.log.Info("approval answered", "session", sid, "request", resp.RequestID,
		"approved", resp.Approved, "by", resp.RespondedBy, "timed_out", resp.TimedOut)

	effect := decision.EffectWait
	switch {
	case !resp.Approved:
		effect = decision.EffectTerminate
	case remaining == 0:
		effect = decision.EffectResume
	}
	at := resp.RespondedAt
	if at.IsZero() {
		at = a.d.now()
	}
	// Written before the answer takes effect, so a resumed session's next
	// decisions follow it in the log.
	if err := a.d.record(ctx, decision.Approval{
		SessionID: sid, Timestamp: at.UTC(), RequestID: resp.RequestID, DecisionID: p.req.Decision.ID,
		Approved: resp.Approved, RespondedBy: resp.RespondedBy, TimedOut: resp.TimedOut,
		Reason: resp.Reason, Effect: effect,
	}); err != nil {
		a.d.beginEnd(ctx, sid, session.StateFailed, auditLostReason(err))
		return fmt.Errorf("the answer to %s could not be recorded, so its session was ended: %w", resp.RequestID, err)
	}

	switch effect {
	case decision.EffectTerminate:
		reason := fmt.Sprintf("approval %s denied by %s", resp.RequestID, resp.RespondedBy)
		if resp.TimedOut {
			reason = fmt.Sprintf("approval %s timed out", resp.RequestID)
		}
		reason += ". " + p.req.Summary + " " + aftermath(p.req.Decision)
		// Ending the session drops its other requests, so no later answer
		// can resume it.
		a.d.beginEnd(ctx, sid, session.StateTerminated, reason)
	case decision.EffectResume:
		if err := a.d.manager.Resume(ctx, sid); err != nil {
			// Nothing is left to answer, so it would stay frozen for good.
			a.d.beginEnd(ctx, sid, session.StateFailed, "resuming after approval failed: "+err.Error())
			return fmt.Errorf("the session could not be resumed and was ended: %w", err)
		}
	}
	return nil
}

func (a *approvals) cancelSession(sid string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, p := range a.pending {
		if p.req.SessionID == sid {
			p.timer.Stop()
			delete(a.pending, id)
		}
	}
}

func (a *approvals) subscribe() (int, <-chan decision.ApprovalRequest) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.nextSub++
	ch := make(chan decision.ApprovalRequest, 32)
	a.subs[a.nextSub] = ch
	return a.nextSub, ch
}

func (a *approvals) unsubscribe(id int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.subs, id)
}
