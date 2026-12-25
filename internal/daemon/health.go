package daemon

import (
	"context"
	"strings"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/session"
	"github.com/stringNameMahin/ALLSEER/pkg/event"
)

const (
	// DefaultHealthEvery is how often the self-test is repeated while sessions
	// are live.
	DefaultHealthEvery = 30 * time.Second
	// DefaultHealthTimeout is longer than the startup one: the records queue
	// behind every live session's events.
	DefaultHealthTimeout = 10 * time.Second
	// healthTries is how many checks in a row have to fail. One can lose its
	// record to a full ring.
	healthTries = 2

	// stalledAfter is how long the dispatch loop can go without a turn before
	// the daemon stops telling shims that their session is governed. The loop
	// takes a turn every second, and waits at most 5 s for one cgroup.
	stalledAfter = 15 * time.Second
)

// health repeats the self-test while the daemon governs. A probe can stop
// running long after it attached, and nothing else would show it: an agent
// nothing observes looks like an agent doing nothing.
//
// Owned by the dispatch goroutine.
type health struct {
	check    *probeCheck
	launched chan error
	deadline time.Time
	next     time.Time
	failed   int
	// dropped is the loss count when the check started.
	dropped uint64
	// skipped is how many skipped probe runs the log has been told of.
	skipped uint64
}

// loopLag is how long ago the dispatch loop last took a turn, and zero before
// its first.
func (d *Daemon) loopLag() time.Duration {
	at := d.lastTurn.Load()
	if at == 0 {
		return 0
	}
	return time.Since(time.Unix(0, at))
}

// checkHealth starts, judges and repeats the check. An error means the probes
// stopped reporting.
func (d *Daemon) checkHealth(ctx context.Context) error {
	h := &d.health
	now := time.Now()
	if h.check == nil {
		if now.Before(h.next) || !d.governing(ctx) {
			return nil
		}
		c, err := d.newProbeCheck()
		if err != nil {
			d.log.Error("the probes could not be re-checked", "err", err)
			h.next = now.Add(d.healthEvery)
			return nil
		}
		h.check, h.deadline = c, now.Add(d.healthTimeout)
		h.dropped = d.tel.CollectorStats().DroppedEvents
		if n := d.tel.SkippedRuns(); n > h.skipped {
			d.log.Warn("the kernel skipped probe runs; an operation of some program on this computer may have gone unrecorded",
				"since_last", n-h.skipped, "total", n)
			h.skipped = n
		}
		h.launched = make(chan error, 1)
		// Starting a process and moving it takes long enough to hold up the
		// events of every session.
		go func(done chan<- error) { done <- c.launch(ctx) }(h.launched)
		return nil
	}

	var problem error
	select {
	case err := <-h.launched:
		h.launched <- nil
		if err != nil {
			// Not being able to look is not the same as seeing nothing.
			d.log.Error("the probes could not be re-checked", "err", err)
			h.next = now.Add(d.healthEvery)
			d.endCheck()
			return nil
		}
	default:
	}
	switch {
	case h.check.wrong != nil:
		problem = h.check.wrong
	case len(h.check.waiting) == 0:
		h.failed, h.next = 0, now.Add(d.healthEvery)
		d.setSelfTest(h.check.result())
		d.endCheck()
		return nil
	case now.Before(h.deadline):
		return nil
	case d.tel.CollectorStats().DroppedEvents > h.dropped:
		// Records were lost while it ran, which explains a missing one. What a
		// loss means for the sessions is fail_closed_on_drop's to decide.
		d.log.Warn("the probes could not be re-checked: records were dropped meanwhile")
		h.next = now
		d.endCheck()
		return nil
	default:
		problem = h.check.missing(d.healthTimeout)
	}
	h.failed++
	h.next = now
	d.endCheck()
	d.log.Error("telemetry self-test failed while governing", "failures_in_a_row", h.failed, "err", problem)
	if h.failed < healthTries {
		return nil
	}
	res, _ := d.selfTestPassed()
	res.Passed, res.At, res.Proved, res.Detail = false, d.now(), nil, problem.Error()
	d.setSelfTest(res)
	return problem
}

// endCheck forgets the current check and cleans up after it once its launch
// has finished.
func (d *Daemon) endCheck() {
	c, launched := d.health.check, d.health.launched
	d.health.check, d.health.launched = nil, nil
	if c == nil {
		return
	}
	d.checks.Go(func() {
		<-launched
		c.cleanup()
	})
}

// observeCheck takes the records of self-test processes, which belong to no
// session. It reports whether e was one.
func (d *Daemon) observeCheck(e *event.Event) bool {
	if !strings.HasPrefix(e.SessionID, selfTestPrefix) {
		return false
	}
	if c := d.health.check; c != nil && c.sid == e.SessionID && c.wrong == nil {
		c.wrong = c.observe(e)
	}
	return true
}

// governing reports whether any session has a running agent.
func (d *Daemon) governing(ctx context.Context) bool {
	list, _ := d.manager.List(ctx, session.Filter{})
	for _, s := range list {
		if s.State == session.StateActive || s.State == session.StateSuspended {
			return true
		}
	}
	return false
}
