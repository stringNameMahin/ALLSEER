package telemetry_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/telemetry"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry/abi"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry/synth"
	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/event"
)

// fakeLoader is a Loader with no kernel: records are pushed by the test and
// map writes are recorded.
type fakeLoader struct {
	mu        sync.Mutex
	raw       chan []byte
	tracked   map[uint64]bool
	refuse    map[string]bool
	stuck     map[string]bool // cannot be detached
	drops     uint64
	lost      map[uint64]uint64 // per cgroup
	lookupErr error
	closed    bool
	attached  []string
	closeOnce sync.Once
}

func newFakeLoader() *fakeLoader {
	return &fakeLoader{raw: make(chan []byte, 64), tracked: map[uint64]bool{}, refuse: map[string]bool{},
		lost: map[uint64]uint64{}}
}

// lose is the kernel dropping n records of one cgroup's processes.
func (f *fakeLoader) lose(cgroup, n uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.drops += n
	f.lost[cgroup] += n
}

func (f *fakeLoader) Load(context.Context, string) error { return nil }
func (f *fakeLoader) Attach(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refuse[name] {
		return errors.New("refused by test")
	}
	f.attached = append(f.attached, name)
	return nil
}
func (f *fakeLoader) Detach(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stuck[name] {
		return errors.New("stuck")
	}
	f.attached = slices.DeleteFunc(f.attached, func(a string) bool { return a == name })
	return nil
}
func (f *fakeLoader) DetachAll(context.Context) error { return nil }
func (f *fakeLoader) RingBuffer(context.Context, string) (<-chan []byte, error) {
	return f.raw, nil
}
func (f *fakeLoader) UpdateMap(_ context.Context, _ string, key, value []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(value) != 8 || binary.NativeEndian.Uint64(value) != 0 {
		return fmt.Errorf("value % x, want eight zero bytes: it is the cgroup's loss count", value)
	}
	f.tracked[binary.NativeEndian.Uint64(key)] = true
	return nil
}
func (f *fakeLoader) LookupMap(_ context.Context, _ string, key []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := binary.NativeEndian.Uint64(key)
	if f.lookupErr != nil {
		return nil, f.lookupErr
	}
	if !f.tracked[id] {
		return nil, telemetry.ErrMapKeyNotFound
	}
	return binary.NativeEndian.AppendUint64(nil, f.lost[id]), nil
}
func (f *fakeLoader) DeleteMap(_ context.Context, _ string, key []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := binary.NativeEndian.Uint64(key)
	if !f.tracked[id] {
		return telemetry.ErrMapKeyNotFound
	}
	delete(f.tracked, id)
	return nil
}
func (f *fakeLoader) ReadCounter(context.Context, string) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.drops, nil
}
func (f *fakeLoader) Close() error {
	f.closeOnce.Do(func() {
		f.mu.Lock()
		f.closed = true
		f.mu.Unlock()
		close(f.raw)
	})
	return nil
}

func (f *fakeLoader) push(t *testing.T, s synth.Spec) {
	t.Helper()
	rec, err := synth.Record(s, uint64(time.Now().UnixNano()))
	if err != nil {
		t.Fatal(err)
	}
	f.raw <- rec
}

func startCollector(t *testing.T, f *fakeLoader, chanSize int) *telemetry.LiveCollector {
	t.Helper()
	c, err := telemetry.NewLiveCollector(telemetry.Config{EventChannelSize: chanSize},
		telemetry.CollectorOptions{Loader: f, Enrichers: []telemetry.Enricher{}, DropPoll: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func next(t *testing.T, c *telemetry.LiveCollector) event.Event {
	t.Helper()
	select {
	case e, ok := <-c.Events():
		if !ok {
			t.Fatal("event stream closed")
		}
		return e
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for an event")
	}
	return event.Event{}
}

func exec(pid, ppid int32, start, cg uint64, file string) synth.Spec {
	return synth.Spec{Type: abi.EvtProcExec, Proc: &synth.Proc{PID: pid, TID: pid, PPID: ppid, CgroupID: cg, StartTime: start, Comm: "x"},
		Exec: &synth.Exec{Filename: file}}
}

func open(pid int32, start, cg uint64, path string) synth.Spec {
	return synth.Spec{Type: abi.EvtFileOpen, Ret: 3, Proc: &synth.Proc{PID: pid, TID: pid, CgroupID: cg, StartTime: start, Comm: "x"},
		File: &synth.File{Path: path}}
}

func TestCollectorAttributesByCgroupAndSequences(t *testing.T) {
	f := newFakeLoader()
	c := startCollector(t, f, 16)
	ctx := context.Background()

	if err := c.AttachCgroup(ctx, "sess-a", 77, 500); err != nil {
		t.Fatal(err)
	}
	if !f.tracked[77] {
		t.Fatal("the cgroup was not written to the kernel filter map")
	}

	f.push(t, exec(500, 1, 10, 77, "/usr/bin/sh"))
	f.push(t, exec(501, 500, 11, 77, "/usr/bin/cat"))
	f.push(t, open(501, 11, 77, "/etc/hostname"))
	f.push(t, open(900, 1, 999, "/etc/shadow")) // stranger cgroup

	e1, e2, e3 := next(t, c), next(t, c), next(t, c)
	for i, e := range []event.Event{e1, e2, e3} {
		if e.SessionID != "sess-a" || e.Sequence != uint64(i+1) {
			t.Fatalf("event %d: session %q seq %d", i, e.SessionID, e.Sequence)
		}
		if e.ID != "sess-a/"+string(rune('1'+i)) {
			t.Fatalf("event %d: ID %q", i, e.ID)
		}
	}
	if e1.Process.AncestryDepth != 0 || e2.Process.AncestryDepth != 1 || e3.Process.AncestryDepth != 1 {
		t.Fatalf("depths = %d %d %d, want 0 1 1", e1.Process.AncestryDepth, e2.Process.AncestryDepth, e3.Process.AncestryDepth)
	}
	if e3.Observation.Kind != capability.KindFileRead {
		t.Fatalf("observation not resolved: %+v", e3.Observation)
	}

	// The stranger's record is counted, never delivered.
	deadline := time.Now().Add(time.Second)
	for c.CollectorStats().Unattributed == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := c.CollectorStats().Unattributed; got != 1 {
		t.Fatalf("Unattributed = %d, want 1", got)
	}
}

// A consumer that falls behind loses nothing: the records wait, in order, where
// there is room for them. What the daemon asks for meanwhile is answered.
func TestCollectorWaitsForASlowConsumer(t *testing.T) {
	f := newFakeLoader()
	c := startCollector(t, f, 1)
	ctx := context.Background()
	if err := c.AttachCgroup(ctx, "s", 5, 0); err != nil {
		t.Fatal(err)
	}
	if c.CollectorStats().Backlogged {
		t.Error("behind before anything happened")
	}
	for range 4 {
		f.push(t, open(10, 1, 5, "/a"))
	}
	// Both names of a rename wait the same way.
	rename := moved(abi.EvtFileRename, "/ws/a", "/ws/b", 0)
	rename.Proc.CgroupID = 5
	f.push(t, rename)
	f.lose(5, 7)
	deadline := time.Now().Add(2 * time.Second)
	for !c.CollectorStats().Backlogged && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	// Longer than a wait is remembered, because this one goes on.
	time.Sleep(150 * time.Millisecond)
	if !c.CollectorStats().Backlogged {
		t.Fatal("not behind with a full channel and records waiting")
	}
	if err := c.AttachCgroup(ctx, "other", 6, 0); err != nil {
		t.Fatal(err)
	}
	if err := c.DetachSession(ctx, "other"); err != nil {
		t.Fatal(err)
	}
	if n := c.TakeLoss(ctx, "s"); n != 7 {
		t.Errorf("TakeLoss = %d while events wait, want the kernel's 7", n)
	}
	for i := 1; i <= 6; i++ {
		if e := next(t, c); e.Sequence != uint64(i) || e.Dropped != 0 {
			t.Fatalf("event %d: seq %d dropped %d", i, e.Sequence, e.Dropped)
		}
	}
	for c.CollectorStats().Backlogged && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if st := c.CollectorStats(); st.Backlogged || st.DroppedEvents != 7 {
		t.Errorf("after catching up: behind %v, dropped %d, want the kernel's 7 only", st.Backlogged, st.DroppedEvents)
	}
}

// A collector waiting for a consumer that has gone away still stops.
func TestCollectorClosesWhileWaiting(t *testing.T) {
	f := newFakeLoader()
	c := startCollector(t, f, 1)
	_ = c.AttachCgroup(context.Background(), "s", 5, 0)
	for range 4 {
		f.push(t, open(10, 1, 5, "/a"))
	}
	for deadline := time.Now().Add(2 * time.Second); !c.CollectorStats().Backlogged && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	closed := make(chan struct{})
	go func() { _ = c.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("Close waits for an event nobody will take")
	}
}

// The ring is shared, the losses are not: a session that floods it must not
// make another session's record read as incomplete.
func TestCollectorChargesKernelDropsToTheSessionThatLostThem(t *testing.T) {
	f := newFakeLoader()
	c := startCollector(t, f, 16)
	ctx := context.Background()
	_ = c.AttachCgroup(ctx, "a", 1, 0)
	_ = c.AttachCgroup(ctx, "b", 2, 0)

	f.lose(1, 7)
	if n := c.TakeLoss(ctx, "a"); n != 7 {
		t.Fatalf("TakeLoss = %d for the session that lost seven records", n)
	}
	f.lose(1, 2)
	f.lose(2, 1)
	if a, b := c.TakeLoss(ctx, "a"), c.TakeLoss(ctx, "b"); a != 2 || b != 1 {
		t.Fatalf("losses = %d and %d, want 2 and 1: only what is new, each its own", a, b)
	}
	if st := c.CollectorStats(); st.KernelDrops != 10 {
		t.Fatalf("KernelDrops = %d, want 10 over every session", st.KernelDrops)
	}
}

// When the kernel cannot say who lost the records, everybody may have.
func TestCollectorChargesKernelDropsToAllWhenItCannotTell(t *testing.T) {
	f := newFakeLoader()
	c := startCollector(t, f, 16)
	ctx := context.Background()
	_ = c.AttachCgroup(ctx, "a", 1, 0)
	_ = c.AttachCgroup(ctx, "b", 2, 0)

	f.mu.Lock()
	f.drops, f.lookupErr = 7, errors.New("refused by test")
	f.mu.Unlock()
	deadline := time.Now().Add(2 * time.Second)
	for c.CollectorStats().KernelDrops < 7 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	f.push(t, open(10, 1, 1, "/a"))
	f.push(t, open(11, 1, 2, "/b"))
	if a, b := next(t, c), next(t, c); a.Dropped != 7 || b.Dropped != 7 {
		t.Fatalf("Dropped = %d and %d, want 7 for both sessions", a.Dropped, b.Dropped)
	}
	if st := c.Stats(); st.DroppedEvents != 7 {
		t.Fatalf("DroppedEvents = %d, want 7", st.DroppedEvents)
	}
}

func TestCollectorRefusesWithoutTheFloor(t *testing.T) {
	f := newFakeLoader()
	f.refuse[telemetry.ProgProcExit] = true
	c, err := telemetry.NewLiveCollector(telemetry.Config{}, telemetry.CollectorOptions{Loader: f})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(context.Background()); !errors.Is(err, telemetry.ErrTelemetryFloor) {
		t.Fatalf("Start without proc_exit = %v, want ErrTelemetryFloor", err)
	}
	if !f.closed {
		t.Fatal("the loader was left open after refusing to start")
	}
}

// A refused non-floor family is a reported gap, not a startup failure, while
// another family still observes each core kind.
func TestCollectorReportsPartialCoverage(t *testing.T) {
	f := newFakeLoader()
	f.refuse[telemetry.ProgConnectExit] = true
	f.refuse[telemetry.ProgPathLink] = true
	c := startCollector(t, f, 4)
	cov := c.Coverage()
	if !cov.Degraded || !slices.Contains(cov.Unobservable, capability.KindFileLink) {
		t.Fatalf("coverage = %+v, want degraded with fs.link unobservable", cov)
	}
	if !slices.Contains(cov.Observable, capability.KindNetConnect) {
		t.Fatal("net.connect reported unobservable though the connect hook attached")
	}
	var found bool
	for _, p := range c.Probes() {
		if p.Name == telemetry.ProgConnectExit && !p.Attached && p.Error != "" {
			found = true
		}
	}
	if !found {
		t.Fatal("the refused probe is not reported with its error")
	}
}

// Whichever half of a pair is refused, neither stays attached: the hooks beside
// the pair leave a call to it as soon as they see its first half.
func TestCollectorAttachesAFamilyWholeOrNotAtAll(t *testing.T) {
	for _, tc := range []struct{ refused, other string }{
		{telemetry.ProgOpenatExit, telemetry.ProgOpenatEnter},
		{telemetry.ProgOpenatEnter, telemetry.ProgOpenatExit},
		{telemetry.ProgConnectExit, telemetry.ProgConnectEnter},
		{telemetry.ProgCredCommit, telemetry.ProgExecCreds},
	} {
		f := newFakeLoader()
		f.refuse[tc.refused] = true
		c := startCollector(t, f, 4)
		if slices.Contains(f.attached, tc.other) {
			t.Errorf("%s stayed attached without %s", tc.other, tc.refused)
		}
		for _, p := range c.Probes() {
			switch p.Name {
			case tc.refused:
				if p.Attached || !strings.Contains(p.Error, "refused by test") {
					t.Errorf("%s: attached %v, error %q", p.Name, p.Attached, p.Error)
				}
			case tc.other:
				if p.Attached || !strings.Contains(p.Error, tc.refused) {
					t.Errorf("%s: attached %v, error %q, want it to name %s", p.Name, p.Attached, p.Error, tc.refused)
				}
			default:
				if !p.Attached {
					t.Errorf("%s was left out for another family's sake: %s", p.Name, p.Error)
				}
			}
		}
	}

	// One that will not come off is reported as what it is.
	f := newFakeLoader()
	f.refuse[telemetry.ProgOpenatExit] = true
	f.stuck = map[string]bool{telemetry.ProgOpenatEnter: true}
	for _, p := range startCollector(t, f, 4).Probes() {
		if p.Name == telemetry.ProgOpenatEnter && (!p.Attached || !strings.Contains(p.Error, "stuck")) {
			t.Errorf("%+v, want attached with the reason", p)
		}
	}
}

// Naming one program of a pair means the pair.
func TestCollectorEnablesWholeFamilies(t *testing.T) {
	f := newFakeLoader()
	c, err := telemetry.NewLiveCollector(telemetry.Config{EnabledProbes: []string{telemetry.ProgOpenatExit, telemetry.FamilySocketConnect}},
		telemetry.CollectorOptions{Loader: f})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	want := []string{telemetry.ProgProcExec, telemetry.ProgProcExit, telemetry.ProgOpenatEnter, telemetry.ProgOpenatExit, telemetry.ProgSocketConnect}
	if !slices.Equal(f.attached, want) {
		t.Errorf("attached %q, want %q", f.attached, want)
	}
	for _, p := range c.Probes() {
		if !p.Attached && p.Error != "not enabled by configuration" {
			t.Errorf("%s: %q", p.Name, p.Error)
		}
	}
}

// Both families behind a core kind gone is a refusal to govern, not a gap:
// nothing would record the credential read or the connection that carries it.
func TestCollectorRefusesWhenACoreKindIsUnobservable(t *testing.T) {
	for _, c := range []struct {
		refuse []string
		dark   string
	}{
		{[]string{telemetry.ProgConnectExit, telemetry.ProgSocketConnect}, "[net.connect]"},
		{[]string{telemetry.ProgOpenatEnter, telemetry.ProgFileOpen}, "[fs.read fs.write fs.create]"},
	} {
		f := newFakeLoader()
		for _, name := range c.refuse {
			f.refuse[name] = true
		}
		col, err := telemetry.NewLiveCollector(telemetry.Config{}, telemetry.CollectorOptions{Loader: f})
		if err != nil {
			t.Fatal(err)
		}
		err = col.Start(context.Background())
		if !errors.Is(err, telemetry.ErrCoreUnobservable) || !strings.Contains(err.Error(), c.dark) {
			t.Errorf("Start without %v = %v, want ErrCoreUnobservable naming %s", c.refuse, err, c.dark)
		}
		if !f.closed {
			t.Errorf("without %v the loader was left open after refusing to start", c.refuse)
		}
	}
}

func TestCollectorAttachRules(t *testing.T) {
	f := newFakeLoader()
	ctx := context.Background()
	c, _ := telemetry.NewLiveCollector(telemetry.Config{}, telemetry.CollectorOptions{Loader: f})
	if err := c.AttachCgroup(ctx, "s", 1, 0); !errors.Is(err, telemetry.ErrNotStarted) {
		t.Fatalf("attach before Start = %v", err)
	}
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.AttachCgroup(ctx, "s", 1, 0); err != nil {
		t.Fatal(err)
	}
	if err := c.AttachCgroup(ctx, "t", 1, 0); !errors.Is(err, telemetry.ErrSessionAttached) {
		t.Fatalf("second session on one cgroup = %v", err)
	}
	if err := c.DetachSession(ctx, "s"); err != nil {
		t.Fatal(err)
	}
	if f.tracked[1] {
		t.Fatal("detach left the cgroup in the kernel filter")
	}
	if err := c.DetachSession(ctx, "s"); !errors.Is(err, telemetry.ErrSessionUnknown) {
		t.Fatalf("second detach = %v", err)
	}
}

func TestCollectorCloseEndsTheStream(t *testing.T) {
	f := newFakeLoader()
	c := startCollector(t, f, 4)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := <-c.Events(); ok {
		t.Fatal("stream still open after Close")
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close = %v", err)
	}
}

// A loss after a session's last event travels on no event, so the end of the
// session asks for it. The poll never fires here: asking reads the counter.
func TestCollectorTakeLossReportsWhatNoEventCarried(t *testing.T) {
	f := newFakeLoader()
	c, err := telemetry.NewLiveCollector(telemetry.Config{EventChannelSize: 16},
		telemetry.CollectorOptions{Loader: f, Enrichers: []telemetry.Enricher{}, DropPoll: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.AttachCgroup(ctx, "a", 1, 0)
	_ = c.AttachCgroup(ctx, "b", 2, 0)

	f.lose(1, 7)
	f.lose(2, 7)
	if n := c.TakeLoss(ctx, "a"); n != 7 {
		t.Fatalf("TakeLoss = %d, want 7", n)
	}
	if n := c.TakeLoss(ctx, "a"); n != 0 {
		t.Fatalf("a second TakeLoss = %d, want 0", n)
	}
	// Taking it for one session leaves it for the other, once.
	f.push(t, open(11, 1, 2, "/b"))
	if e := next(t, c); e.Dropped != 7 {
		t.Fatalf("Dropped = %d for the other session, want 7", e.Dropped)
	}
	if n := c.TakeLoss(ctx, "b"); n != 0 {
		t.Fatalf("TakeLoss after the event reported it = %d, want 0", n)
	}
	if n := c.TakeLoss(ctx, "unknown"); n != 0 {
		t.Fatalf("TakeLoss for an unknown session = %d", n)
	}
	if st := c.CollectorStats(); st.KernelDrops != 14 {
		t.Fatalf("KernelDrops = %d, want 14 counted once", st.KernelDrops)
	}
}

// A record nothing can read names no session, so every session is told.
func TestCollectorChargesUnreadableRecordsToSessions(t *testing.T) {
	f := newFakeLoader()
	c := startCollector(t, f, 16)
	ctx := context.Background()
	_ = c.AttachCgroup(ctx, "a", 1, 0)
	f.raw <- []byte("not a record")
	f.push(t, open(10, 1, 1, "/a"))
	if e := next(t, c); e.Dropped != 1 {
		t.Fatalf("Dropped = %d after an unreadable record, want 1", e.Dropped)
	}
}

func moved(typ abi.EventType, src, dst string, flags uint32) synth.Spec {
	return synth.Spec{Type: typ, Flags: uint32(abi.AllseerEvtFOutcomeUnknown),
		Proc: &synth.Proc{PID: 10, TID: 10, CgroupID: 1, StartTime: 1, Comm: "mv"},
		File: &synth.File{Path: src, NewPath: dst, Inode: 77, PathFlags: flags}}
}

// An operation on two names is judged on both: the file it takes, and the name
// it fills as the creation it is.
func TestCollectorReportsBothEndsOfARenameOrLink(t *testing.T) {
	type ev struct {
		kind         capability.Kind
		target, from string
	}
	for _, tc := range []struct {
		name string
		spec synth.Spec
		want []ev
	}{
		{"rename", moved(abi.EvtFileRename, "/ws/job", "/etc/cron.d/job", 0), []ev{
			{capability.KindFileRename, "/ws/job", ""},
			{capability.KindFileCreate, "/etc/cron.d/job", "/ws/job"}}},
		{"link", moved(abi.EvtFileLink, "/ws/a", "/ws/b", 0), []ev{
			{capability.KindFileLink, "/ws/a", ""},
			{capability.KindFileCreate, "/ws/b", "/ws/a"}}},
		// Swapping a decoy with a key puts the key where the decoy was.
		{"exchange", moved(abi.EvtFileRename, "/ws/x", "/h/.ssh/id", uint32(abi.AllseerPathExchanged)), []ev{
			{capability.KindFileRename, "/ws/x", ""},
			{capability.KindFileCreate, "/h/.ssh/id", "/ws/x"},
			{capability.KindFileRename, "/h/.ssh/id", ""},
			{capability.KindFileCreate, "/ws/x", "/h/.ssh/id"}}},
		// A name the kernel walk could not finish is unevaluable, not absent.
		{"unreadable destination", moved(abi.EvtFileRename, "/ws/x", "", 0), []ev{
			{capability.KindFileRename, "/ws/x", ""},
			{capability.KindFileCreate, "", "/ws/x"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeLoader()
			c, err := telemetry.NewLiveCollector(telemetry.Config{EventChannelSize: 16},
				telemetry.CollectorOptions{Loader: f, Enrichers: []telemetry.Enricher{&telemetry.PathEnricher{}}})
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			_ = c.AttachCgroup(context.Background(), "s", 1, 0)
			f.push(t, tc.spec)
			f.push(t, open(10, 1, 1, "/end"))
			for i, w := range tc.want {
				e := next(t, c)
				got := ev{e.Capability, e.Observation.Target, e.File.MovedFrom}
				if got != w {
					t.Fatalf("event %d = %+v, want %+v", i+1, got, w)
				}
				if e.Observation.Kind != w.kind || e.File.Truncated != (w.target == "") {
					t.Errorf("event %d: observed as %s, truncated %v", i+1, e.Observation.Kind, e.File.Truncated)
				}
				if e.Sequence != uint64(i+1) || e.ID != fmt.Sprintf("s/%d", i+1) || e.SessionID != "s" || e.Process.PID != 10 {
					t.Errorf("event %d is numbered %s seq %d for %s", i+1, e.ID, e.Sequence, e.SessionID)
				}
			}
			if e := next(t, c); e.File.Path != "/end" || int(e.Sequence) != len(tc.want)+1 {
				t.Fatalf("after %d events came %s seq %d", len(tc.want), e.File.Path, e.Sequence)
			}
		})
	}
}

// What removes a file, changes its permissions, empties it or makes a symbolic
// link is judged on that file, by the kernel's name for it.
func TestCollectorJudgesTheFileARecordNames(t *testing.T) {
	f := newFakeLoader()
	c, err := telemetry.NewLiveCollector(telemetry.Config{EventChannelSize: 16},
		telemetry.CollectorOptions{Loader: f, Enrichers: []telemetry.Enricher{&telemetry.PathEnricher{}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.AttachCgroup(context.Background(), "s", 1, 0)
	for _, tc := range []struct {
		typ  abi.EventType
		file synth.File
		kind capability.Kind
		want string
	}{
		{abi.EvtFileUnlink, synth.File{Path: "/h/doc/a"}, capability.KindFileDelete, "/h/doc/a"},
		{abi.EvtFileChmod, synth.File{Path: "/h/.ssh/id", Mode: 0o644}, capability.KindFileChmod, "/h/.ssh/id"},
		{abi.EvtFileWrite, synth.File{Path: "/h/db", Flags: 0x201}, capability.KindFileWrite, "/h/db"},
		{abi.EvtFileSymlink, synth.File{Path: "../ws/x", NewPath: "/h/bin/x"}, capability.KindFileCreate, "/h/bin/x"},
		{abi.EvtFileUnlink, synth.File{Path: "/h/doc/a", PathFlags: uint32(abi.AllseerDirTruncated)}, capability.KindFileDelete, ""},
	} {
		f.push(t, synth.Spec{Type: tc.typ, Flags: uint32(abi.AllseerEvtFOutcomeUnknown), File: &tc.file,
			Proc: &synth.Proc{PID: 10, TID: 10, CgroupID: 1, StartTime: 1, Comm: "x"}})
		e := next(t, c)
		if e.Observation.Kind != tc.kind || e.Observation.Target != tc.want || !e.Result.OutcomeUnobserved {
			t.Errorf("%s of %+v is judged as %s of %q", tc.typ, tc.file, e.Observation.Kind, e.Observation.Target)
		}
	}
}

// slowFirst makes every fourth event slow to enrich and counts how many are
// enriched at once.
type slowFirst struct {
	mu       sync.Mutex
	now, max int
}

func (*slowFirst) Name() string { return "slow" }
func (s *slowFirst) Enrich(_ context.Context, e *event.Event) error {
	s.mu.Lock()
	s.now++
	s.max = max(s.max, s.now)
	s.mu.Unlock()
	if strings.HasSuffix(e.File.Path, "0") || strings.HasSuffix(e.File.Path, "4") {
		time.Sleep(2 * time.Millisecond)
	}
	e.File.ResolvedPath = e.File.Path
	s.mu.Lock()
	s.now--
	s.mu.Unlock()
	return nil
}

// Records are looked up side by side and still delivered in the order the
// kernel wrote them, with nothing missing when the stream ends.
func TestCollectorKeepsTheOrderOfRecordsItLooksUpTogether(t *testing.T) {
	if runtime.GOMAXPROCS(0) < 4 {
		t.Skip("one worker on this machine")
	}
	f, slow := newFakeLoader(), &slowFirst{}
	c, err := telemetry.NewLiveCollector(telemetry.Config{EventChannelSize: 1000},
		telemetry.CollectorOptions{Loader: f, Enrichers: []telemetry.Enricher{slow}, DropPoll: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.AttachCgroup(context.Background(), "s-a", 7001, 100); err != nil {
		t.Fatal(err)
	}
	const n = 400
	var recs [][]byte
	for i := range n {
		rec, err := synth.Record(open(100, 1, 7001, fmt.Sprintf("/p/%d", i)), uint64(i+1))
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, rec)
	}
	go func() {
		for _, rec := range recs {
			f.raw <- rec
		}
		_ = f.Close()
	}()
	i := 0
	for e := range c.Events() {
		if want := fmt.Sprintf("/p/%d", i); e.File.Path != want || e.File.ResolvedPath != want || e.Sequence != uint64(i+1) || e.Dropped != 0 {
			t.Fatalf("event %d is %s (%s) with sequence %d and %d dropped", i, e.File.Path, e.File.ResolvedPath, e.Sequence, e.Dropped)
		}
		i++
	}
	if i != n {
		t.Errorf("%d events delivered, want %d", i, n)
	}
	if slow.max < 2 {
		t.Error("records were looked up one at a time")
	}
}

// blocked says which process it is asked about, and does not answer until it
// is released.
type blocked struct {
	asked chan int32
	until chan struct{}
}

func (blocked) Name() string { return "blocked" }
func (b blocked) Enrich(_ context.Context, e *event.Event) error {
	b.asked <- e.Process.PID
	<-b.until
	return nil
}

// A lookup that hangs does not keep the collector from closing, and a process
// nobody asked to watch is not looked up at all.
func TestCollectorClosesWhileALookupHangs(t *testing.T) {
	f, b := newFakeLoader(), blocked{make(chan int32, 8), make(chan struct{})}
	defer close(b.until)
	c, err := telemetry.NewLiveCollector(telemetry.Config{EventChannelSize: 10},
		telemetry.CollectorOptions{Loader: f, Enrichers: []telemetry.Enricher{b}, DropPoll: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.AttachCgroup(context.Background(), "s-a", 7001, 100); err != nil {
		t.Fatal(err)
	}
	f.push(t, open(55, 1, 9999, "/not/ours"))
	f.push(t, open(100, 1, 7001, "/p"))
	if pid := <-b.asked; pid != 100 {
		t.Errorf("process %d was looked up, and only 100 is in a session", pid)
	}
	time.Sleep(50 * time.Millisecond)
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close waits for a lookup that never finishes")
	}
	if _, ok := <-c.Events(); ok {
		t.Error("an event was delivered without its lookup")
	}
}
