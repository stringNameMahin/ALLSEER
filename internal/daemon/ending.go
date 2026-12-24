package daemon

import (
	"context"
	"fmt"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/session"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
)

const (
	// drainEvery is how often sessions being ended are looked at while no
	// event arrives.
	drainEvery = 10 * time.Millisecond
	// drainMax bounds the wait for a session's last events.
	drainMax = 5 * time.Second
)

// drain is a session on its way down. Its tree is killed, and the events it
// left behind are still being judged and recorded: what an agent did between
// being caught and being killed is the evidence that matters most.
//
// Owned by the dispatch goroutine.
type drain struct {
	result  session.State
	reason  string
	started time.Time
	// last is when the session's latest event arrived.
	last time.Time
	// mark is the count of handled events that covers everything queued when
	// the session was first quiet. Zero until then. Counting past it is what
	// finds events queued behind other sessions' events.
	mark uint64
	// outlived means the tree could not be killed.
	outlived bool
	done     chan struct{}
}

// beginEnd kills a session's tree and starts recording what it left behind.
// The returned channel closes once the session has ended. Must run on the
// loop.
func (d *Daemon) beginEnd(ctx context.Context, sid string, result session.State, reason string) <-chan struct{} {
	return d.startDrain(ctx, sid, result, reason, true)
}

func (d *Daemon) startDrain(ctx context.Context, sid string, result session.State, reason string, kill bool) <-chan struct{} {
	if dr := d.draining[sid]; dr != nil {
		return dr.done
	}
	done := make(chan struct{})
	s, err := d.manager.Get(ctx, sid)
	if err != nil || session.IsTerminal(s.State) {
		close(done)
		return done
	}
	d.mu.Lock()
	info := d.sessions[sid]
	var g SessionGroup
	if info != nil {
		info.ending = true
		g = info.group
	}
	d.mu.Unlock()
	d.approvals.cancelSession(sid)

	// Nothing ever ran, so there is nothing to wait for.
	if g == nil {
		d.finish(ctx, sid, result, reason, false)
		close(done)
		return done
	}
	now := time.Now()
	dr := &drain{result: result, reason: reason, started: now, last: now, done: done}
	if kill {
		if err := g.Kill(ctx); err != nil {
			d.log.Error("killing session tree", "session", sid, "err", err)
			dr.outlived = true
		}
	}
	d.draining[sid] = dr
	return done
}

// endAndWait ends a session from outside the loop and waits until it has
// ended.
func (d *Daemon) endAndWait(ctx context.Context, sid string, result session.State, reason string) error {
	var done <-chan struct{}
	if err := d.onLoop(ctx, func() {
		done = d.beginEnd(context.WithoutCancel(ctx), sid, result, reason)
	}); err != nil {
		return err
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// pumpDrains finishes the sessions whose last events have been handled. A
// session is done when it has been quiet for the settle time and everything
// queued at that point, from any session, has been handled. cut finishes all
// of them now. Must run on the loop.
func (d *Daemon) pumpDrains(ctx context.Context, cut bool) {
	if len(d.draining) == 0 {
		return
	}
	now := time.Now()
	for sid, dr := range d.draining {
		// While telemetry is behind, its last events can be in none of the
		// queues that can be counted.
		if dr.mark == 0 && now.Sub(dr.last) >= d.settle && !d.tel.CollectorStats().Backlogged {
			dr.mark = d.handled + uint64(len(d.tel.Events()))
			if dr.mark == 0 {
				dr.mark = 1
				d.handled++
			}
		}
		complete := d.eventsClosed || (dr.mark != 0 && d.handled >= dr.mark)
		if !complete && !cut && now.Sub(dr.started) < drainMax {
			continue
		}
		reason := dr.reason
		if !complete {
			// Not knowing how many were left is itself a loss.
			d.recordLoss(sid, 1)
			reason += fmt.Sprintf("; its last events were still arriving after %s and were not all recorded",
				now.Sub(dr.started).Round(time.Millisecond))
		}
		delete(d.draining, sid)
		d.finish(ctx, sid, dr.result, reason, dr.outlived)
		close(dr.done)
	}
}

// drainAll handles events until every session being ended has ended, or ctx
// does. For the shutdown path, where Run no longer reads events.
func (d *Daemon) drainAll(ctx context.Context) {
	events := d.tel.Events()
	if d.eventsClosed {
		events = nil
	}
	for len(d.draining) > 0 {
		cut := false
		select {
		case e, ok := <-events:
			if !ok {
				d.eventsClosed, events = true, nil
			} else {
				d.handleEvent(ctx, &e)
			}
		case fn := <-d.control:
			fn()
		case <-time.After(drainEvery):
		case <-ctx.Done():
			cut = true
		}
		d.pumpDrains(ctx, cut)
	}
}

// finish records a session's outcome: it collects the losses nothing has
// reported yet, detaches telemetry, removes the cgroup, and writes the end
// record. The tree is already dead unless outlived says otherwise. Must run
// on the loop.
func (d *Daemon) finish(ctx context.Context, sid string, result session.State, reason string, outlived bool) {
	d.mu.Lock()
	info := d.sessions[sid]
	d.mu.Unlock()

	// A loss is normally carried by the session's next event. At the end
	// there is none, so it is asked for.
	d.recordLoss(sid, d.tel.TakeLoss(ctx, sid))
	_ = d.tel.DetachSession(ctx, sid)
	if info != nil && info.group != nil {
		if outlived {
			d.leaveBehind(ctx, sid, info.group)
		} else if err := info.group.Remove(); err != nil {
			d.log.Warn("removing session cgroup", "session", sid, "err", err)
		}
	}
	d.approvals.cancelSession(sid)

	out := session.Outcome{Result: result, Reason: reason}
	if ms := d.stateOf(sid); ms != nil {
		out = ms.Outcome(reason)
		out.Result = result
		if !out.TelemetryComplete && result == session.StateCompleted {
			out.Reason += "; telemetry was incomplete"
		}
	}
	if err := d.manager.End(ctx, sid, out); err != nil {
		d.log.Warn("ending session", "session", sid, "err", err)
	}
	_ = d.record(ctx, d.sessionEnd(ctx, sid, out))
	d.dispatch.Release(sid)
	d.log.Info("session ended", "session", sid, "result", result, "reason", reason)
}

// leaveBehind handles a tree that survived the attempt to kill it. It is
// frozen if it can be, and listed with the leftovers, so an operator can find
// and kill it after the session is gone.
func (d *Daemon) leaveBehind(ctx context.Context, sid string, g SessionGroup) {
	r := decision.Leftover{SessionID: sid, Timestamp: d.now().UTC(), Action: decision.LeftoverFrozen,
		By: "session end", Reason: "the process tree could not be killed when its session ended"}
	if err := g.Freeze(ctx); err != nil {
		r.Action = decision.LeftoverFreezeFailed
		r.Reason += ", and could not be frozen: " + err.Error()
	}
	d.mu.Lock()
	d.leftovers[sid] = true
	d.mu.Unlock()
	if lg, err := d.groups.Leftover(sid); err == nil {
		r.PIDs = pids32(lg)
	}
	d.log.Error("a session tree outlived its session; see allseerctl leftovers", "session", sid, "action", r.Action)
	_ = d.record(ctx, r)
}

func (d *Daemon) stateOf(sid string) *session.MemoryState {
	st, ok := d.manager.State(sid)
	if !ok {
		return nil
	}
	ms, _ := st.(*session.MemoryState)
	return ms
}

func (d *Daemon) recordLoss(sid string, n uint64) {
	if ms := d.stateOf(sid); ms != nil {
		ms.RecordLoss(n)
	}
}

// auditLost ends a session whose record could not be written. A session that
// cannot be recorded is not governed, whatever its mode.
func (d *Daemon) auditLost(sid string, err error) {
	if sid == "" {
		return
	}
	d.later(func() { d.beginEnd(context.Background(), sid, session.StateFailed, auditLostReason(err)) })
}

func auditLostReason(err error) string { return "the audit log could not be written: " + err.Error() }
