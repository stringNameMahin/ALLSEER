package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/policy"
	"github.com/stringNameMahin/ALLSEER/internal/session"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry/abi"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry/synth"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
)

func connect(ip string) synth.Spec {
	return synth.Spec{Type: abi.EvtNetConnect, Ret: 0,
		Net: &synth.Net{Family: 2, DestAddr: netip.MustParseAddr(ip), DestPort: 443}}
}

// ended waits for sid's end record.
func (r *rig) ended(t *testing.T, sid string) decision.SessionEnd {
	t.Helper()
	var end decision.SessionEnd
	waitFor(t, "the end record of "+sid, func() bool {
		for _, e := range recordsOf[decision.SessionEnd](r.audit) {
			if e.SessionID == sid {
				end = e
				return true
			}
		}
		return false
	})
	return end
}

// What an agent did between the act that got it killed and the kill is the
// evidence that matters most: here the credential read is caught, and the
// connection that carried the secret away is queued behind it.
func TestEventsQueuedBehindAKillAreRecorded(t *testing.T) {
	r := newRig(t, policy.ModeEnforce, time.Minute)
	sid := r.start(t, "run the go tests")
	specs := []synth.Spec{read("/home/dev/.ssh/id_rsa")}
	for range 40 {
		specs = append(specs, read(r.ws+"/main.go"))
	}
	r.feed(t, sid, append(specs, connect("203.0.113.9"))...)

	end := r.ended(t, sid)
	if end.Result != string(session.StateTerminated) || !end.TelemetryComplete {
		t.Fatalf("end = %+v, want terminated with complete telemetry", end)
	}
	got := r.audit.all()
	if len(got) != 42 {
		t.Fatalf("%d of 42 events were recorded", len(got))
	}
	last := got[41]
	if !strings.Contains(fmt.Sprint(last.Reasoning), "203.0.113.9") {
		t.Fatalf("last decision = %+v, want the connection", last.Reasoning)
	}
	if !got[0].Enforced || last.Enforced {
		t.Fatalf("enforced: first %v, last %v; only the first caused the kill", got[0].Enforced, last.Enforced)
	}
	if k := r.audit.order(); k[len(k)-1] != decision.RecordSessionEnd {
		t.Fatalf("the audit log ends with %s, want the session's end", k[len(k)-1])
	}
}

// Events of one session queued behind another's are waited for as well.
func TestEndWaitsForEventsBehindAnotherSession(t *testing.T) {
	r := newRig(t, policy.ModeMonitor, time.Minute)
	a, b := r.start(t, "run the go tests"), r.start(t, "run the go tests")
	stop := make(chan struct{})
	err := r.d.onLoop(context.Background(), func() {
		// Held on the loop, so everything below is queued when it goes on.
		for range 60 {
			r.feed(t, b, read(r.ws+"/b.go"))
		}
		r.feed(t, a, read(r.ws+"/a.go"))
		r.d.beginEnd(context.Background(), a, session.StateCompleted, "done")
		time.Sleep(3 * r.d.settle)
		close(stop)
	})
	if err != nil {
		t.Fatal(err)
	}
	<-stop
	r.ended(t, a)
	n := 0
	for _, d := range r.audit.all() {
		if d.SessionID == a {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d decisions for the ended session, want its one queued event", n)
	}
}

// While records wait in the kernel's buffer, a quiet session is not a finished
// one: its last events may be among them.
func TestEndWaitsWhileTelemetryIsBehind(t *testing.T) {
	r := newRig(t, policy.ModeMonitor, time.Minute)
	sid := r.start(t, "run the go tests")
	r.tel.behind.Store(true)
	done := make(chan error, 1)
	go func() { _, err := r.client.EndSession(context.Background(), sid, 0); done <- err }()
	select {
	case err := <-done:
		t.Fatalf("the session ended with events still to come: %v", err)
	case <-time.After(4 * r.d.settle):
	}
	r.feed(t, sid, read(r.ws+"/main.go"))
	r.tel.behind.Store(false)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if end := r.ended(t, sid); !end.TelemetryComplete || len(r.audit.all()) != 1 {
		t.Fatalf("end = %+v with %d decisions, want the late event recorded", end, len(r.audit.all()))
	}
}

// A loss after the last event has no event to travel on.
func TestTrailingLossMakesTelemetryIncomplete(t *testing.T) {
	r := newRig(t, policy.ModeMonitor, time.Minute)
	sid := r.start(t, "run the go tests")
	r.feed(t, sid, read(r.ws+"/main.go"))
	r.tel.mu.Lock()
	r.tel.loss = 7
	r.tel.mu.Unlock()
	if _, err := r.client.EndSession(context.Background(), sid, 0); err != nil {
		t.Fatal(err)
	}
	end := r.ended(t, sid)
	if end.TelemetryComplete || end.Result != string(session.StateCompleted) || !strings.Contains(end.Reason, "telemetry was incomplete") {
		t.Fatalf("end = %+v, want completed and marked incomplete", end)
	}
}

// A decision that cannot be recorded ends its session in every mode, and only
// that session.
func TestUnrecordableDecisionEndsTheSession(t *testing.T) {
	for _, mode := range []policy.Mode{policy.ModeMonitor, policy.ModeInteractive, policy.ModeEnforce} {
		t.Run(string(mode), func(t *testing.T) {
			r := newRig(t, mode, time.Minute)
			sid, other := r.start(t, "run the go tests"), r.start(t, "run the go tests")
			r.audit.mu.Lock()
			r.audit.decErr = errors.New("disk full")
			r.audit.mu.Unlock()
			r.feed(t, sid, read(r.ws+"/main.go"))
			end := r.ended(t, sid)
			if end.Result != string(session.StateFailed) || !strings.Contains(end.Reason, "disk full") {
				t.Fatalf("end = %+v, want failed naming the audit failure", end)
			}
			if _, killed := r.groups.get(sid).state(); !killed {
				t.Fatal("the unrecorded session kept running")
			}
			if _, killed := r.groups.get(other).state(); killed {
				t.Fatal("a session with nothing to record was killed too")
			}
		})
	}
}

// Stopping the daemon records what is still queued, after Run has returned.
func TestShutdownRecordsQueuedEvents(t *testing.T) {
	r := newRig(t, policy.ModeMonitor, time.Minute)
	sid := r.start(t, "run the go tests")
	idle, err := r.create(t)
	if err != nil {
		t.Fatal(err)
	}
	r.stop()
	r.feed(t, sid, read(r.ws+"/main.go"), connect("203.0.113.9"))
	r.d.Shutdown(context.Background())
	if n := len(r.audit.all()); n != 2 {
		t.Fatalf("%d of 2 queued events were recorded", n)
	}
	for _, id := range []string{sid, idle} {
		if end := r.ended(t, id); end.Result != string(session.StateFailed) || !end.TelemetryComplete {
			t.Fatalf("end = %+v, want failed with complete telemetry", end)
		}
	}
}

// Running out of time leaves an outcome that says so, not a clean one.
func TestShutdownOutOfTimeIsMarkedIncomplete(t *testing.T) {
	r := newRig(t, policy.ModeMonitor, time.Minute)
	sid := r.start(t, "run the go tests")
	r.stop()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.d.Shutdown(ctx)
	if end := r.ended(t, sid); end.TelemetryComplete || !strings.Contains(end.Reason, "not all recorded") {
		t.Fatalf("end = %+v, want marked incomplete", end)
	}
	if _, killed := r.groups.get(sid).state(); !killed {
		t.Fatal("the session kept running")
	}
}

// A tree that cannot be killed stays visible after its session is gone.
func TestTreeThatOutlivesItsSessionIsListed(t *testing.T) {
	r := newRig(t, policy.ModeMonitor, time.Minute)
	sid := r.start(t, "run the go tests")
	g := r.groups.get(sid)
	g.failKill(errors.New("cgroup.kill: EIO"))
	if _, err := r.client.EndSession(context.Background(), sid, 0); err != nil {
		t.Fatal(err)
	}
	r.ended(t, sid)
	if frozen, _ := g.state(); !frozen {
		t.Fatal("the surviving tree was not frozen")
	}
	recs := recordsOf[decision.Leftover](r.audit)
	if len(recs) != 1 || recs[0].SessionID != sid || recs[0].Action != decision.LeftoverFrozen || len(recs[0].PIDs) != 1 {
		t.Fatalf("leftover records = %+v, want the frozen tree", recs)
	}
	r.d.mu.Lock()
	listed := r.d.leftovers[sid]
	r.d.mu.Unlock()
	if !listed {
		t.Fatal("the surviving tree is not listed as a leftover")
	}
}
