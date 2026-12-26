package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/ipc"
	"github.com/stringNameMahin/ALLSEER/internal/policy"
	"github.com/stringNameMahin/ALLSEER/internal/session"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
)

func isCode(err error, code ipc.ErrorCode) bool {
	var e *ipc.Error
	return errors.As(err, &e) && e.Code == code
}

func skipAsRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root is exempt from this limit")
	}
}

func (r *rig) create(t *testing.T) (string, error) {
	t.Helper()
	resp, err := r.client.CreateSession(context.Background(),
		ipc.CreateSessionRequest{Prompt: "run the go tests", WorkspaceRoot: r.ws})
	if err != nil {
		return "", err
	}
	return resp.SessionID, nil
}

// One user could hold every slot with sessions they never start. The
// per-user cap stops at its limit, and a cancelled session frees its slot.
func TestOneUserCannotHoldEverySessionSlot(t *testing.T) {
	skipAsRoot(t)
	r := newRigWith(t, policy.ModeMonitor, time.Minute, func(_ *rig, o *Options) {
		o.Config.Daemon.MaxSessionsPerUser = 2
	})
	ctx := context.Background()
	first, err := r.create(t)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.create(t); err != nil {
		t.Fatal(err)
	}
	if _, err := r.create(t); !isCode(err, ipc.ErrCodeBusy) {
		t.Fatalf("third session for one user = %v, want busy", err)
	}
	s, err := r.client.CancelSession(ctx, first, "not needed")
	if err != nil {
		t.Fatal(err)
	}
	if s.State != session.StateTerminated || !strings.Contains(s.Outcome.Reason, "before the agent started") ||
		!strings.Contains(s.Outcome.Reason, "not needed") {
		t.Fatalf("cancelled session = %s: %q", s.State, s.Outcome.Reason)
	}
	if _, err := r.create(t); err != nil {
		t.Fatalf("a session after a cancel = %v, want a free slot", err)
	}
}

// Creates that race past the count must not exceed a cap together: the count
// and the reservation are one step. Each cap is checked with the other out of
// the way.
func TestConcurrentCreatesStayWithinTheCap(t *testing.T) {
	for _, tc := range []struct {
		name          string
		total, perUID int
	}{
		{"global", 3, 100},
		{"per user", 100, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.perUID < tc.total {
				skipAsRoot(t)
			}
			r := newRigWith(t, policy.ModeMonitor, time.Minute, func(_ *rig, o *Options) {
				o.Config.Daemon.MaxConcurrentSessions = tc.total
				o.Config.Daemon.MaxSessionsPerUser = tc.perUID
			})
			var (
				wg      sync.WaitGroup
				mu      sync.Mutex
				ok      int
				refused int
			)
			for range 12 {
				wg.Go(func() {
					_, err := r.create(t)
					mu.Lock()
					defer mu.Unlock()
					switch {
					case err == nil:
						ok++
					case isCode(err, ipc.ErrCodeBusy):
						refused++
					default:
						t.Errorf("create: %v", err)
					}
				})
			}
			wg.Wait()
			if ok != 3 || refused != 9 {
				t.Fatalf("12 racing creates under a cap of 3: %d created, %d refused", ok, refused)
			}
			if n := r.d.activeCount(); n != 3 {
				t.Fatalf("live sessions = %d, want 3", n)
			}
		})
	}
}

// A session nobody starts is ended once its time is up, instead of holding a
// slot and an approved envelope for as long as the daemon runs.
func TestUnstartedSessionExpires(t *testing.T) {
	r := newRigWith(t, policy.ModeMonitor, time.Minute, func(_ *rig, o *Options) {
		o.Config.Daemon.UnstartedSessionTTL = 50 * time.Millisecond
	})
	ctx := context.Background()
	sid, err := r.create(t)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.client.ApproveEnvelope(ctx, ipc.ApproveEnvelopeRequest{SessionID: sid, Approved: true}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the unstarted session to expire", func() bool {
		s, err := r.client.GetSession(ctx, sid)
		return err == nil && s.State == session.StateTerminated
	})
	s, _ := r.client.GetSession(ctx, sid)
	if !strings.Contains(s.Outcome.Reason, "not started within") {
		t.Fatalf("expiry reason = %q", s.Outcome.Reason)
	}
	if err := r.client.StartSession(ctx, sid, 4242); err == nil {
		t.Fatal("an expired session started")
	}
}

// A started session is not expired by the unstarted TTL.
func TestStartedSessionIsNotExpired(t *testing.T) {
	r := newRigWith(t, policy.ModeMonitor, time.Minute, func(_ *rig, o *Options) {
		o.Config.Daemon.UnstartedSessionTTL = 50 * time.Millisecond
	})
	sid := r.start(t, "run the go tests")
	time.Sleep(1500 * time.Millisecond)
	s, err := r.client.GetSession(context.Background(), sid)
	if err != nil || s.State != session.StateActive {
		t.Fatalf("started session after the TTL = %v, %v; want active", s, err)
	}
}

// An envelope is approved for one launch. A refused start ends the session,
// so the approval cannot be bound to some other process afterwards.
func TestRefusedStartEndsTheSession(t *testing.T) {
	r := newRigWith(t, policy.ModeMonitor, time.Minute, func(_ *rig, o *Options) {
		o.Host = fakeHost{ppid: 1}
	})
	ctx := context.Background()
	sid, err := r.create(t)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.client.ApproveEnvelope(ctx, ipc.ApproveEnvelopeRequest{SessionID: sid, Approved: true}); err != nil {
		t.Fatal(err)
	}
	if err := r.client.StartSession(ctx, sid, 4242); !isCode(err, ipc.ErrCodePermissionDenied) {
		t.Fatalf("starting a pid that is not the caller's child = %v, want permission_denied", err)
	}
	s, err := r.client.GetSession(ctx, sid)
	if err != nil || s.State != session.StateFailed {
		t.Fatalf("session after a refused start = %v, %v; want failed", s, err)
	}
	if err := r.client.StartSession(ctx, sid, 4242); !isCode(err, ipc.ErrCodeAlreadyStarted) {
		t.Fatalf("second start = %v, want already_started", err)
	}
}

// Cancelling a running session kills its tree and records who ended it.
func TestCancelRunningSessionKillsItsTree(t *testing.T) {
	r := newRig(t, policy.ModeMonitor, time.Minute)
	ctx := context.Background()
	sid := r.start(t, "run the go tests")
	s, err := r.client.CancelSession(ctx, sid, "runaway")
	if err != nil {
		t.Fatal(err)
	}
	if s.State != session.StateTerminated || !strings.Contains(s.Outcome.Reason, "cancelled by dev: runaway") {
		t.Fatalf("cancelled session = %s: %q", s.State, s.Outcome.Reason)
	}
	if _, killed := r.groups.get(sid).state(); !killed {
		t.Fatal("the session tree was not killed")
	}
	again, err := r.client.CancelSession(ctx, sid, "")
	if err != nil || again.State != session.StateTerminated {
		t.Fatalf("cancelling an ended session = %v, %v", again, err)
	}
}

// An agent cannot cancel its own session, and cannot watch what is decided
// about it: it would learn what gets flagged.
func TestGovernedCallerCannotCancelOrStream(t *testing.T) {
	skipAsRoot(t)
	r := newRig(t, policy.ModeMonitor, time.Minute)
	ctx := context.Background()
	sid := r.start(t, "run the go tests")
	r.groups.govern(int32(os.Getpid()), sid)

	if _, err := r.client.CancelSession(ctx, sid, ""); !isCode(err, ipc.ErrCodePermissionDenied) {
		t.Fatalf("CancelSession from a governed caller = %v, want permission_denied", err)
	}
	if _, err := r.client.StreamDecisions(ctx, sid); !isCode(err, ipc.ErrCodePermissionDenied) {
		t.Fatalf("StreamDecisions from a governed caller = %v, want permission_denied", err)
	}
	if _, err := r.client.StreamDecisions(ctx, ""); !isCode(err, ipc.ErrCodePermissionDenied) {
		t.Fatalf("unfiltered StreamDecisions from a governed caller = %v, want permission_denied", err)
	}
	if _, err := r.client.StreamApprovals(ctx); !isCode(err, ipc.ErrCodePermissionDenied) {
		t.Fatalf("StreamApprovals from a governed caller = %v, want permission_denied", err)
	}
	if s, _ := r.client.GetSession(ctx, sid); s == nil || session.IsTerminal(s.State) {
		t.Fatal("the refused cancel ended the session anyway")
	}
}

func recv(ch <-chan decision.Decision) (decision.Decision, bool) {
	select {
	case d, ok := <-ch:
		return d, ok
	default:
		return decision.Decision{}, false
	}
}

// The hub sends a decision to its owner, to root, and to a stream bound to
// its session, and to no one else.
func TestHubDeliversOnlyToWhoMaySee(t *testing.T) {
	h := newHub()
	_, alice, _ := h.subscribe(ipc.Peer{UID: 1000}, "")
	_, bob, _ := h.subscribe(ipc.Peer{UID: 1001}, "")
	_, root, _ := h.subscribe(ipc.Peer{UID: 0}, "")
	_, bound, _ := h.subscribe(ipc.Peer{UID: 1001}, "s-1")

	h.publish(decision.Decision{ID: "d1", SessionID: "s-1"}, 1000, true)
	if _, ok := recv(alice); !ok {
		t.Error("the owner did not get its decision")
	}
	if _, ok := recv(root); !ok {
		t.Error("root did not get the decision")
	}
	if _, ok := recv(bound); !ok {
		t.Error("the stream bound to the session did not get it")
	}
	if d, ok := recv(bob); ok {
		t.Errorf("another user got %s", d.ID)
	}

	h.publish(decision.Decision{ID: "d2", SessionID: "s-9"}, 0, false)
	if d, ok := recv(alice); ok {
		t.Errorf("a decision with no known owner reached a user: %s", d.ID)
	}
	if _, ok := recv(root); !ok {
		t.Error("root did not get the decision with no known owner")
	}
}

// A client that was told its stream is open misses nothing after that, and one
// past the cap is told so instead of getting a feed with nothing in it.
func TestAStreamIsOpenOnceItSaysSo(t *testing.T) {
	skipAsRoot(t)
	r := newRig(t, policy.ModeMonitor, time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sid := r.start(t, "run the go tests")
	for i := range maxStreamsPerUID {
		if _, err := r.client.StreamDecisions(ctx, sid); err != nil {
			t.Fatal(err)
		}
		r.d.hub.mu.Lock()
		subscribed := len(r.d.hub.subs)
		r.d.hub.mu.Unlock()
		if subscribed != i+1 {
			t.Fatalf("stream %d was reported open with %d subscribed", i+1, subscribed)
		}
	}
	if _, err := r.client.StreamDecisions(ctx, sid); !isCode(err, ipc.ErrCodeBusy) {
		t.Fatalf("stream past the cap = %v, want busy", err)
	}
	if _, err := r.client.StreamApprovals(ctx); err != nil {
		t.Fatalf("approvals, which have no cap = %v", err)
	}
	r.d.approvals.mu.Lock()
	defer r.d.approvals.mu.Unlock()
	if len(r.d.approvals.subs) != 1 {
		t.Fatalf("%d approval subscribers, want 1", len(r.d.approvals.subs))
	}
}

// One user cannot open streams without bound, and a stream that falls
// behind is dropped and counted instead of stalling the pipeline.
func TestHubCapsStreamsAndDropsLaggards(t *testing.T) {
	h := newHub()
	var ids []int
	for range maxStreamsPerUID {
		id, _, err := h.subscribe(ipc.Peer{UID: 1000}, "")
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if _, _, err := h.subscribe(ipc.Peer{UID: 1000}, ""); !isCode(err, ipc.ErrCodeBusy) {
		t.Fatalf("stream past the cap = %v, want busy", err)
	}
	if _, _, err := h.subscribe(ipc.Peer{UID: 0}, ""); err != nil {
		t.Fatalf("root stream = %v, want no cap", err)
	}
	h.unsubscribe(ids[0])
	_, slow, err := h.subscribe(ipc.Peer{UID: 1000}, "")
	if err != nil {
		t.Fatalf("stream after one closed = %v", err)
	}

	for i := range 1100 {
		h.publish(decision.Decision{ID: fmt.Sprint("d", i), SessionID: "s-1"}, 1000, true)
	}
	if h.droppedCount() == 0 {
		t.Fatal("no stream was dropped after falling 1100 decisions behind")
	}
	n := 0
	for range slow {
		n++
	}
	if n != 1024 {
		t.Fatalf("the dropped stream delivered %d buffered decisions, want 1024 then closed", n)
	}
	if _, _, err := h.subscribe(ipc.Peer{UID: 1000}, ""); err != nil {
		t.Fatalf("a dropped stream still holds its slot: %v", err)
	}
}

// A slot stops counting the moment its session does. Counted twice, even for
// an instant, a session costs another user's create its place.
func TestFilledSlotIsNotCountedTwice(t *testing.T) {
	r := newRig(t, policy.ModeMonitor, time.Minute)
	peer := ipc.Peer{UID: 4321}
	reserved := func() int {
		r.d.slots.Lock()
		defer r.d.slots.Unlock()
		return r.d.creating + r.d.creatingBy[peer.UID]
	}
	place, err := r.d.reserveSlot(peer)
	if err != nil {
		t.Fatal(err)
	}
	if err := place.fill(func() error { return errors.New("not registered") }); err == nil || reserved() != 2 {
		t.Fatalf("fill = %v with %d reserved, want the slot kept until it is released", err, reserved())
	}
	if err := place.fill(func() error { return nil }); err != nil || reserved() != 0 {
		t.Fatalf("fill = %v with %d still reserved", err, reserved())
	}
	place.release()
	if n := reserved(); n != 0 {
		t.Fatalf("releasing a filled slot left %d reserved", n)
	}
}
