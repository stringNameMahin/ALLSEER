package daemon

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/policy"
	"github.com/stringNameMahin/ALLSEER/internal/session"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
)

// ask raises one request in sid for each address and returns every request
// then open.
func (r *rig) ask(t *testing.T, sid string, ips ...string) []decision.ApprovalRequest {
	t.Helper()
	before := len(r.open(t))
	for _, ip := range ips {
		r.feed(t, sid, egress(ip))
	}
	waitFor(t, "the requests", func() bool { return len(r.open(t)) == before+len(ips) })
	return r.open(t)
}

func (r *rig) open(t *testing.T) []decision.ApprovalRequest {
	t.Helper()
	p, err := r.client.PendingApprovals(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (r *rig) answer(id string, approve bool) error {
	return r.client.RespondApproval(context.Background(), decision.ApprovalResponse{RequestID: id, Approved: approve})
}

// The daemon denies on timeout whatever its configuration says, so a setting
// that got past the loader still cannot approve.
func TestTimeoutDeniesWhateverTheConfigurationSays(t *testing.T) {
	r := newRigWith(t, policy.ModeInteractive, 100*time.Millisecond, func(_ *rig, o *Options) {
		o.Config.Policy.ApprovalTimeoutAction = "allow"
	})
	sid := r.start(t, "run the go tests")
	r.feed(t, sid, egress("203.0.113.9"))
	end := r.ended(t, sid)
	if end.Result != string(session.StateTerminated) || !strings.Contains(end.Reason, "timed out") {
		t.Fatalf("end = %+v, want terminated by the timeout", end)
	}
}

// An event handled while an approval is being answered opens a new request.
// The answer to the older one must not thaw the session under it.
func TestAnswerDoesNotThawASessionWithANewerRequest(t *testing.T) {
	r := newRig(t, policy.ModeInteractive, time.Minute)
	sid := r.start(t, "run the go tests")
	first := r.ask(t, sid, "203.0.113.9")

	// The second event arrives after the answer is taken and before it
	// takes effect.
	var once sync.Once
	r.audit.mu.Lock()
	r.audit.onRecord = func(rec decision.Record) {
		if rec.RecordKind() != decision.RecordApproval {
			return
		}
		once.Do(func() {
			r.feed(t, sid, egress("203.0.113.10"))
			time.Sleep(100 * time.Millisecond)
		})
	}
	r.audit.mu.Unlock()
	if err := r.answer(first[0].ID, true); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the newer request", func() bool { return len(r.open(t)) == 1 })
	if frozen, _ := r.groups.get(sid).state(); !frozen {
		t.Fatal("the session runs while a request for it is open")
	}
	s, err := r.client.GetSession(context.Background(), sid)
	if err != nil || s.State != session.StateSuspended {
		t.Fatalf("session = %+v, %v, want suspended", s, err)
	}
}

// Approving one of two requests leaves the session frozen for the other.
func TestSessionThawsOnlyAfterItsLastRequest(t *testing.T) {
	r := newRig(t, policy.ModeInteractive, time.Minute)
	sid := r.start(t, "run the go tests")
	reqs := r.ask(t, sid, "203.0.113.9", "203.0.113.10")

	if err := r.answer(reqs[0].ID, true); err != nil {
		t.Fatal(err)
	}
	if frozen, _ := r.groups.get(sid).state(); !frozen {
		t.Fatal("thawed with a request still open")
	}
	if err := r.answer(reqs[1].ID, true); err != nil {
		t.Fatal(err)
	}
	// The answer has taken effect by the time it is acknowledged.
	if frozen, _ := r.groups.get(sid).state(); frozen {
		t.Fatal("still frozen after the last request was approved")
	}
	a := recordsOf[decision.Approval](r.audit)
	if len(a) != 2 || a[0].Effect != decision.EffectWait || a[1].Effect != decision.EffectResume {
		t.Fatalf("approval records = %+v, want wait then resume", a)
	}
}

// Only one of several answers to a request takes effect, and the others are
// told so.
func TestOnlyOneAnswerIsAccepted(t *testing.T) {
	r := newRig(t, policy.ModeInteractive, time.Minute)
	sid := r.start(t, "run the go tests")
	req := r.ask(t, sid, "203.0.113.9")[0]

	const n = 8
	var accepted atomic.Int32
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			if errs[i] = r.answer(req.ID, true); errs[i] == nil {
				accepted.Add(1)
			}
		})
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("%d answers accepted, want 1", accepted.Load())
	}
	for _, err := range errs {
		if err != nil && !strings.Contains(err.Error(), "no longer pending") {
			t.Errorf("late answer: %v, want it to say the request is no longer pending", err)
		}
	}
	if a := recordsOf[decision.Approval](r.audit); len(a) != 1 {
		t.Errorf("approval records = %d, want 1", len(a))
	}
}

// An approval that could not do what it says is reported as an error, and
// the session does not stay frozen with nothing left to answer.
func TestApprovalThatHadNoEffectIsAnError(t *testing.T) {
	cases := map[string]struct {
		breakIt func(*rig, string)
		says    string
	}{
		"thaw fails": {func(r *rig, sid string) {
			r.groups.get(sid).failThaw(errors.New("injected thaw failure"))
		}, "injected thaw failure"},
		"answer cannot be recorded": {func(r *rig, _ string) {
			r.audit.mu.Lock()
			defer r.audit.mu.Unlock()
			r.audit.recErr = errors.New("disk full")
		}, "disk full"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, policy.ModeInteractive, time.Minute)
			sid := r.start(t, "run the go tests")
			req := r.ask(t, sid, "203.0.113.9")[0]
			c.breakIt(r, sid)
			err := r.answer(req.ID, true)
			if err == nil || !strings.Contains(err.Error(), c.says) {
				t.Fatalf("answer = %v, want an error naming %q", err, c.says)
			}
			waitFor(t, "the session to fail", func() bool {
				s, _ := r.client.GetSession(context.Background(), sid)
				return s != nil && s.State == session.StateFailed
			})
			if _, killed := r.groups.get(sid).state(); !killed {
				t.Fatal("the session's tree was left behind")
			}
		})
	}
}

// An answer covers one request. Asking for more is refused, and the request
// stays open.
func TestRememberIsRefused(t *testing.T) {
	r := newRig(t, policy.ModeInteractive, time.Minute)
	sid := r.start(t, "run the go tests")
	req := r.ask(t, sid, "203.0.113.9")[0]
	err := r.client.RespondApproval(context.Background(), decision.ApprovalResponse{
		RequestID: req.ID, Approved: true, Remember: true})
	if err == nil || !strings.Contains(err.Error(), "not remembered") {
		t.Fatalf("answer = %v, want it refused", err)
	}
	if len(r.open(t)) != 1 {
		t.Fatal("the refused answer closed the request")
	}
	if frozen, _ := r.groups.get(sid).state(); !frozen {
		t.Fatal("the refused answer thawed the session")
	}
}
