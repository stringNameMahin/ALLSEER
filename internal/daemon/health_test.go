package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/ipc"
	"github.com/stringNameMahin/ALLSEER/internal/policy"
	"github.com/stringNameMahin/ALLSEER/internal/session"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry"
	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/event"
)

// checked builds a rig whose probes answer each self-test as behave says.
// Checks are numbered from 1; the first is the startup one. The records of the
// other three families follow the open's when the open is reported.
func checked(t *testing.T, behave func(n int32) probeBehaviour) (*rig, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	r := newRigWith(t, policy.ModeMonitor, time.Minute, func(r *rig, o *Options) {
		o.HealthEvery, o.HealthTimeout = time.Millisecond, 100*time.Millisecond
		o.Prober = func(ctx context.Context, path string) (int, func() error, func() error, error) {
			return fakeProber(r.tel, behave(n.Add(1)))(ctx, path)
		}
	})
	return r, &n
}

func TestTheSelfTestIsRepeatedWhileGoverning(t *testing.T) {
	t.Parallel()
	r, n := checked(t, func(int32) probeBehaviour { return probeReports })
	started := r.d.status().SelfTest.At

	time.Sleep(1200 * time.Millisecond)
	if n.Load() != 1 {
		t.Fatalf("%d checks with nothing governed, want only the startup one", n.Load())
	}
	sid := r.start(t, "run the go tests")
	waitFor(t, "a repeated check", func() bool { return r.d.status().SelfTest.At.After(started) })
	if st := r.d.status(); !st.SelfTest.Passed || !st.TelemetryHealthy {
		t.Fatalf("status = %+v, want healthy", st.SelfTest)
	}
	// Its records belong to no session.
	if ds := r.audit.all(); len(ds) != 0 {
		t.Fatalf("the check was judged as a session's activity: %+v", ds)
	}
	if un := r.d.dispatch.Stats().Unattributed; un != 0 {
		t.Fatalf("%d records of the check reached the dispatcher", un)
	}
	if s, _ := r.client.GetSession(context.Background(), sid); s == nil || s.State != session.StateActive {
		t.Fatalf("session after a passing check = %+v", s)
	}
	waitFor(t, "the check's cgroup to go", func() bool {
		r.groups.mu.Lock()
		defer r.groups.mu.Unlock()
		for id, g := range r.groups.groups {
			g.mu.Lock()
			left := strings.HasPrefix(id, selfTestPrefix) && !g.removed
			g.mu.Unlock()
			if left {
				return false
			}
		}
		return true
	})
}

// Probes that stop reporting end every session as failed, in every mode, and
// stop the daemon: an agent nothing observes looks like one doing nothing.
func TestSilentProbesEndEverySession(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		b    probeBehaviour
		says string
	}{
		"silent":        {probeSilent, "no record"},
		"wrong outcome": {probeWrongError, "not ENOENT"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r, _ := checked(t, func(n int32) probeBehaviour {
				if n == 1 {
					return probeReports
				}
				return c.b
			})
			sid := r.start(t, "run the go tests")
			select {
			case err := <-r.ran:
				if !errors.Is(err, ErrProbesSilent) {
					t.Fatalf("Run = %v, want ErrProbesSilent", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the daemon went on governing")
			}
			end := r.ended(t, sid)
			if end.Result != string(session.StateFailed) || !strings.Contains(end.Reason, "stopped reporting") ||
				!strings.Contains(end.Reason, c.says) {
				t.Fatalf("end = %+v", end)
			}
			if _, killed := r.groups.get(sid).state(); !killed {
				t.Fatal("the agent was left running")
			}
			if st := r.d.status(); st.TelemetryHealthy || st.SelfTest.Passed {
				t.Fatalf("status = %+v, want unhealthy", st.SelfTest)
			}
		})
	}
}

// One lost record is not proof that the probes are dead.
func TestOneFailedCheckIsRetried(t *testing.T) {
	t.Parallel()
	r, n := checked(t, func(n int32) probeBehaviour {
		if n%2 == 0 {
			return probeSilent
		}
		return probeReports
	})
	sid := r.start(t, "run the go tests")
	deadline := time.Now().Add(15 * time.Second)
	for n.Load() < 5 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n.Load() < 5 {
		t.Fatalf("only %d checks ran", n.Load())
	}
	if s, _ := r.client.GetSession(context.Background(), sid); s == nil || s.State != session.StateActive {
		t.Fatalf("session = %+v, want still active", s)
	}
}

// A check that cannot be started proves nothing about the probes, so it ends
// no session.
func TestACheckThatCannotStartEndsNothing(t *testing.T) {
	t.Parallel()
	var n atomic.Int32
	r := newRigWith(t, policy.ModeMonitor, time.Minute, func(r *rig, o *Options) {
		o.HealthEvery, o.HealthTimeout = time.Millisecond, 50*time.Millisecond
		o.Prober = func(ctx context.Context, path string) (int, func() error, func() error, error) {
			if n.Add(1) > 1 {
				return 0, nil, nil, errors.New("injected fork failure")
			}
			return fakeProber(r.tel, probeReports)(ctx, path)
		}
	})
	sid := r.start(t, "run the go tests")
	waitFor(t, "a few attempts", func() bool { return n.Load() >= 2 })
	time.Sleep(1500 * time.Millisecond)
	if s, _ := r.client.GetSession(context.Background(), sid); s == nil || s.State != session.StateActive {
		t.Fatalf("session = %+v, want still active", s)
	}
}

// Records dropped during a check explain a missing one, so the check says
// nothing about the probes.
func TestDropsDuringACheckAreNotSilentProbes(t *testing.T) {
	t.Parallel()
	var tel *fakeTel
	var n atomic.Int32
	r := newRigWith(t, policy.ModeMonitor, time.Minute, func(r *rig, o *Options) {
		tel = r.tel
		o.HealthEvery, o.HealthTimeout = time.Millisecond, 50*time.Millisecond
		o.Prober = func(ctx context.Context, path string) (int, func() error, func() error, error) {
			if n.Add(1) == 1 {
				return fakeProber(tel, probeReports)(ctx, path)
			}
			tel.dropped.Add(1)
			return fakeProber(tel, probeSilent)(ctx, path)
		}
	})
	sid := r.start(t, "run the go tests")
	deadline := time.Now().Add(15 * time.Second)
	for n.Load() < 4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n.Load() < 4 {
		t.Fatalf("only %d checks ran", n.Load())
	}
	if s, _ := r.client.GetSession(context.Background(), sid); s == nil || s.State != session.StateActive {
		t.Fatalf("session = %+v, want still active", s)
	}
}

// lockedBuffer is a log that can be read while the daemon writes it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The kernel tells nobody when it leaves a probe run out, so the daemon does:
// in the status, and in the log once for each increase.
func TestSkippedProbeRunsAreReported(t *testing.T) {
	t.Parallel()
	var logs lockedBuffer
	var n atomic.Int32
	r := newRigWith(t, policy.ModeMonitor, time.Minute, func(r *rig, o *Options) {
		o.Logger = slog.New(slog.NewTextHandler(&logs, nil))
		o.HealthEvery, o.HealthTimeout = time.Millisecond, 100*time.Millisecond
		o.Prober = func(ctx context.Context, path string) (int, func() error, func() error, error) {
			n.Add(1)
			return fakeProber(r.tel, probeReports)(ctx, path)
		}
	})
	r.start(t, "run the go tests")
	told := func() int { return strings.Count(logs.String(), "the kernel skipped probe runs") }
	another := func() {
		t.Helper()
		want := n.Load() + 1
		waitFor(t, "another check", func() bool { return n.Load() >= want })
	}
	another()
	if told() != 0 || r.d.status().SkippedRuns != 0 {
		t.Fatalf("reported skipped runs where there were none: %s", logs.String())
	}
	r.tel.skipped.Store(5)
	waitFor(t, "the log to say so", func() bool { return told() > 0 })
	another()
	if told() != 1 || r.d.status().SkippedRuns != 5 {
		t.Errorf("told %d times of %d runs, want once of 5", told(), r.d.status().SkippedRuns)
	}
	r.tel.skipped.Store(7)
	waitFor(t, "the log to say so again", func() bool { return told() > 1 })
	if !strings.Contains(logs.String(), "since_last=2 total=7") {
		t.Errorf("the increase was not told of: %s", logs.String())
	}
}

// Every family the host attached has to report, each with a record only it
// could have produced.
func TestTheSelfTestProvesEachAttachedFamily(t *testing.T) {
	const sid = selfTestPrefix + "x"
	records := map[string]event.Event{
		telemetry.FamilyOpenat: {Capability: capability.KindFileRead, File: &event.FilePayload{Path: "/absent"},
			Result: event.Result{ReturnCode: -2, Errno: "ENOENT"}},
		telemetry.FamilyFileOpen: {Capability: capability.KindFileRead,
			File: &event.FilePayload{Path: SelfTestDir, KernelPath: true}, Result: event.Result{Succeeded: true}},
		telemetry.FamilyConnect: {Capability: capability.KindNetConnect,
			Network: &event.NetworkPayload{DestAddr: SelfTestAddr, DestPort: SelfTestPort}, Result: event.Result{Succeeded: true}},
		telemetry.FamilyProcExec: {Capability: capability.KindProcessExec, Exec: &event.ExecPayload{Filename: "/x"}},
	}
	newCheck := func() *probeCheck {
		c := &probeCheck{d: &Daemon{now: time.Now}, sid: sid, path: "/absent", waiting: map[string]bool{}}
		for f := range records {
			c.waiting[f] = true
		}
		return c
	}
	for family, e := range records {
		c := newCheck()
		if err := c.observe(&e); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(c.proved, []string{family}) {
			t.Errorf("the %s record proved %v", family, c.proved)
		}
		if err := c.missing(time.Second); strings.Contains(err.Error(), family) {
			t.Errorf("%s is reported missing after it reported: %v", family, err)
		}
	}
	// Records the other half of the build could have produced prove nothing.
	for name, e := range map[string]event.Event{
		"an open the hook did not name": {Capability: capability.KindFileRead, File: &event.FilePayload{Path: SelfTestDir}},
		"a connect with no outcome": {Capability: capability.KindNetConnect,
			Network: &event.NetworkPayload{DestAddr: SelfTestAddr, DestPort: SelfTestPort},
			Result:  event.Result{OutcomeUnobserved: true}},
	} {
		c := newCheck()
		if err := c.observe(&e); err != nil || len(c.proved) != 0 {
			t.Errorf("%s proved %v, %v", name, c.proved, err)
		}
	}
}

// The check waits for the families the host attached and no others.
func TestTheSelfTestSkipsMissingFamilies(t *testing.T) {
	d, tel := newUntested(t, probeReports, true)
	tel.families = []telemetry.FamilyCoverage{
		{Name: telemetry.FamilyFileOpen, Complete: false}, {Name: telemetry.FamilyConnect, Complete: true}}
	c, err := d.newProbeCheck()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.waiting) != 2 || !c.waiting[telemetry.FamilyOpenat] || !c.waiting[telemetry.FamilyConnect] {
		t.Fatalf("waiting for %v, want openat and connect", c.waiting)
	}
	if _, err := d.SelfTest(context.Background()); err == nil || !strings.Contains(err.Error(), "connect") {
		t.Fatalf("self-test with the connect probe silent = %v, want it named", err)
	}
}

// A daemon whose loop has stopped does not tell a shim that its agent is
// governed, and says so in its status.
func TestAStalledLoopIsReported(t *testing.T) {
	t.Parallel()
	var alive atomic.Int32
	r := newRigWith(t, policy.ModeMonitor, time.Minute, func(_ *rig, o *Options) {
		o.Alive = func() { alive.Add(1) }
	})
	ctx := context.Background()
	sid := r.start(t, "run the go tests")
	waitFor(t, "a sign of life from the loop", func() bool { return alive.Load() > 0 })

	release := make(chan struct{})
	held := make(chan struct{})
	r.d.later(func() { close(held); <-release })
	<-held
	was := alive.Load()
	r.d.lastTurn.Store(time.Now().Add(-stalledAfter - time.Second).UnixNano())
	_, err := r.client.GetSession(ctx, sid)
	var pe *ipc.Error
	if !errors.As(err, &pe) || pe.Code != ipc.ErrCodeStalled {
		t.Errorf("GetSession with the loop stopped = %v, want stalled", err)
	}
	if st, err := r.client.Status(ctx); err != nil || st.TelemetryHealthy || st.LoopLag < stalledAfter {
		t.Errorf("status = %+v, %v, want unhealthy with the lag", st, err)
	}
	time.Sleep(1200 * time.Millisecond)
	if alive.Load() != was {
		t.Error("the watchdog was fed while the loop was stopped")
	}
	close(release)
	waitFor(t, "the loop to recover", func() bool { _, err := r.client.GetSession(ctx, sid); return err == nil })
}
