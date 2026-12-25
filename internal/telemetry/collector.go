package telemetry

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/telemetry/resolve"
	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/event"
)

// Collector errors.
var (
	// ErrTelemetryFloor means proc_exec or proc_exit did not attach. Without
	// them nothing can be attributed, so the collector refuses to start rather
	// than report a quiet session.
	ErrTelemetryFloor = errors.New("telemetry: core probes (proc_exec, proc_exit) are not attached; refusing to govern")

	// ErrCoreUnobservable means no attached family observes a core kind, so
	// file opens or connects would go unrecorded. The collector refuses to
	// start rather than govern without them. See CoreKinds.
	ErrCoreUnobservable = errors.New("telemetry: core kinds are unobservable on this host; refusing to govern")

	// ErrNotStarted means a session operation was called before Start.
	ErrNotStarted = errors.New("telemetry: collector is not started")

	// ErrSessionAttached means the session or its cgroup is already attached.
	ErrSessionAttached = errors.New("telemetry: session or cgroup is already attached")

	// ErrSessionUnknown means the session is not attached.
	ErrSessionUnknown = errors.New("telemetry: session is not attached")
)

const (
	defaultEventChannelSize = 4096
	defaultDropPoll         = 250 * time.Millisecond
	detachGrace             = 2 * time.Second
	// backlogWindow is how long after a wait the consumer counts as behind. A
	// full buffer empties into the channel as fast as the consumer reads, so
	// while there is one the waits are far closer together than this.
	backlogWindow = 100 * time.Millisecond
)

// CollectorOptions are the parts of a collector that are not configuration.
type CollectorOptions struct {
	// Loader drives the BPF object. Required.
	Loader Loader
	// Decoder turns records into events. Nil uses this build's decoder.
	Decoder Decoder
	// Enrichers run in order on every attributed event. Nil installs the path,
	// exec and loopback enrichers.
	Enrichers []Enricher
	// Tracker records process ancestry. Nil creates one.
	Tracker *ProcTracker
	// SkipLoad means the loader already holds a loaded object.
	SkipLoad bool
	// DropPoll is how often the kernel drop counter is read.
	DropPoll time.Duration
	// Now is the clock for uptime. Nil means time.Now.
	Now func() time.Time
}

// CollectorStats is SourceStats plus the losses specific to a live collector.
type CollectorStats struct {
	event.SourceStats
	// KernelDrops are records the probes could not reserve ring space for.
	KernelDrops uint64 `json:"kernel_drops"`
	// Backlogged means the consumer is behind by more than Events holds, or was
	// a moment ago, so records wait in the kernel's buffer.
	Backlogged bool `json:"backlogged"`
	// Unattributed are records from a cgroup no session holds.
	Unattributed uint64 `json:"unattributed"`
	// EnrichErrors counts enricher failures. Those events are still delivered,
	// unresolved, so they reach validation as indeterminate.
	EnrichErrors uint64 `json:"enrich_errors"`
	// Sessions is the number of attached sessions.
	Sessions int `json:"sessions"`
}

type collSession struct {
	id       string
	cgroupID uint64
	seq      uint64
	pending  uint64 // records lost since the last delivered event
	kernel   uint64 // the kernel's loss count for the cgroup, already charged
	detached bool
}

// LiveCollector implements Collector over a Loader.
//
// A few goroutines decode and enrich records as the ring buffer yields them.
// One then takes them in their original order, attributes them by cgroup,
// tracks ancestry, resolves the observation, and delivers. When the consumer is
// behind it waits, and the records stay in the kernel's buffer. That holds many
// times more of them than anything here, and counts what it has to refuse
// against the session that lost it. The next delivered event of that session
// carries the count in Event.Dropped.
type LiveCollector struct {
	cfg       Config
	loader    Loader
	decoder   Decoder
	enrichers []Enricher
	tracker   *ProcTracker
	skipLoad  bool
	dropPoll  time.Duration
	now       func() time.Time

	out chan event.Event

	mu        sync.Mutex
	sessions  map[string]*collSession
	byCgroup  map[uint64]*collSession
	probes    []ProbeInfo
	started   bool
	closed    bool
	startedAt time.Time
	cancel    context.CancelFunc
	done      chan struct{}
	closeOnce sync.Once

	// pollMu serialises reads of the kernel's drop counter; lastKernel is the
	// value already charged. Taken before mu, never after.
	pollMu     sync.Mutex
	lastKernel uint64

	received     atomic.Uint64
	decodeErrs   atomic.Uint64
	kernelDrops  atomic.Uint64
	unattributed atomic.Uint64
	enrichErrs   atomic.Uint64
	// waited is when delivery last had to wait for the consumer, in nanoseconds.
	waited atomic.Int64
}

var _ Collector = (*LiveCollector)(nil)

// NewLiveCollector returns a collector over opts.Loader.
func NewLiveCollector(cfg Config, opts CollectorOptions) (*LiveCollector, error) {
	if opts.Loader == nil {
		return nil, errors.New("telemetry: a loader is required")
	}
	dec := opts.Decoder
	if dec == nil {
		dec = NewDecoder()
	}
	enr := opts.Enrichers
	if enr == nil {
		paths := &PathEnricher{}
		enr = []Enricher{paths, &ExecEnricher{Paths: paths}, &TargetEnricher{}, &LoopbackEnricher{}}
	}
	tr := opts.Tracker
	if tr == nil {
		tr = NewProcTracker()
	}
	size := cfg.EventChannelSize
	if size <= 0 {
		size = defaultEventChannelSize
	}
	poll := opts.DropPoll
	if poll <= 0 {
		poll = defaultDropPoll
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &LiveCollector{
		cfg:       cfg,
		loader:    opts.Loader,
		decoder:   dec,
		enrichers: enr,
		tracker:   tr,
		skipLoad:  opts.SkipLoad,
		dropPoll:  poll,
		now:       now,
		out:       make(chan event.Event, size),
		sessions:  make(map[string]*collSession),
		byCgroup:  make(map[uint64]*collSession),
		done:      make(chan struct{}),
	}, nil
}

// Events returns the stream. It closes after Close.
func (c *LiveCollector) Events() <-chan event.Event { return c.out }

// Tracker exposes the process tracker.
func (c *LiveCollector) Tracker() *ProcTracker { return c.tracker }

// Start loads the object, attaches probes, enforces the attribution floor and
// the core kinds, and begins draining the ring buffer.
func (c *LiveCollector) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.closed:
		return ErrClosed
	case c.started:
		return nil
	}

	if !c.skipLoad {
		if err := c.loader.Load(ctx, c.cfg.ObjectPath); err != nil {
			return err
		}
	}

	c.probes = c.attachLocked(ctx)
	if !floorAttached(c.probes) {
		_ = c.loader.Close()
		return fmt.Errorf("%w\n%s", ErrTelemetryFloor, ComputeCoverage(c.probes).BugReport())
	}
	if cov := ComputeCoverage(c.probes); len(cov.UnobservableCore()) > 0 {
		_ = c.loader.Close()
		return fmt.Errorf("%w: %v\n%s", ErrCoreUnobservable, cov.UnobservableCore(), cov.BugReport())
	}

	raw, err := c.loader.RingBuffer(ctx, MapEvents)
	if err != nil {
		_ = c.loader.Close()
		return err
	}

	runCtx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	c.started = true
	c.startedAt = c.now()
	ahead, work := make(chan *prepared, maxPrepared), make(chan *prepared, maxPrepared)
	go feed(runCtx, raw, ahead, work)
	for range min(max(runtime.GOMAXPROCS(0)/2, 1), maxWorkers) {
		go c.prepareAll(runCtx, work)
	}
	go c.run(runCtx, ahead)
	return nil
}

// attachLocked attaches every enabled family and returns per-probe status.
//
// A family is attached whole or not at all. The programs of one rely on each
// other: file_open leaves an open to openat_exit whenever openat_enter ran, so
// with only the first of that pair attached no program would report it.
func (c *LiveCollector) attachLocked(ctx context.Context) []ProbeInfo {
	enabled := map[string]bool{}
	for _, n := range c.cfg.EnabledProbes {
		enabled[n] = true
	}
	errs := map[string]string{}
	attached := map[string]bool{}
	for _, f := range AllProbeFamilies() {
		// One program of a family stands for all of it.
		if len(enabled) > 0 && !f.Floor && !enabled[f.Name] && !slices.ContainsFunc(f.Programs, func(p string) bool { return enabled[p] }) {
			for _, name := range f.Programs {
				errs[name] = "not enabled by configuration"
			}
			continue
		}
		for i, name := range f.Programs {
			err := c.loader.Attach(ctx, name)
			if err == nil {
				attached[name] = true
				continue
			}
			for _, other := range f.Programs {
				errs[other] = "left out: " + name + ", which it needs, could not be attached"
			}
			errs[name] = err.Error()
			for _, done := range f.Programs[:i] {
				if err := c.loader.Detach(ctx, done); err != nil {
					errs[done] += "; and it could not be detached: " + err.Error()
					continue
				}
				delete(attached, done)
			}
			break
		}
	}

	if p, ok := c.loader.(interface{ Probes() []ProbeInfo }); ok {
		probes := p.Probes()
		for i := range probes {
			if probes[i].Error == "" {
				probes[i].Error = errs[probes[i].Name]
			}
		}
		return probes
	}
	descs := AllProbes()
	out := make([]ProbeInfo, 0, len(descs))
	for _, d := range descs {
		out = append(out, ProbeInfo{
			Name:         d.Name,
			Family:       d.Family,
			Type:         d.Type,
			AttachPoint:  d.AttachPoint,
			Capabilities: capabilitiesFor([]ProbeDescriptor{d}),
			Loaded:       true,
			Attached:     attached[d.Name],
			Error:        errs[d.Name],
		})
	}
	return out
}

func floorAttached(probes []ProbeInfo) bool {
	var exec, exit bool
	for _, p := range probes {
		switch p.Name {
		case ProgProcExec:
			exec = p.Attached
		case ProgProcExit:
			exit = p.Attached
		}
	}
	return exec && exit
}

// SkippedRuns counts the probe runs the kernel left out because the same probe
// was already at work on that CPU. It is for the whole computer: what a skipped
// run would have reported, and for whom, is not known.
func (c *LiveCollector) SkippedRuns() uint64 {
	if l, ok := c.loader.(interface{ SkippedRuns() uint64 }); ok {
		return l.SkippedRuns()
	}
	return 0
}

// Probes reports per-probe status as of Start.
func (c *LiveCollector) Probes() []ProbeInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]ProbeInfo(nil), c.probes...)
}

// Coverage reports what the attached probes can observe.
func (c *LiveCollector) Coverage() Coverage { return ComputeCoverage(c.Probes()) }

// AttachSession begins collecting for the cgroup rootPID is in. The cgroup
// must be dedicated to the session: every process in it is attributed to it.
func (c *LiveCollector) AttachSession(ctx context.Context, sessionID string, rootPID int32) error {
	id, err := CgroupIDOfPID(rootPID)
	if err != nil {
		return err
	}
	return c.AttachCgroup(ctx, sessionID, id, rootPID)
}

// AttachCgroup begins collecting for a session's dedicated cgroup. rootPID,
// when positive, is registered as the session's depth-0 process.
func (c *LiveCollector) AttachCgroup(ctx context.Context, sessionID string, cgroupID uint64, rootPID int32) error {
	if sessionID == "" || cgroupID == 0 {
		return errors.New("telemetry: session ID and cgroup ID are required")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.started || c.closed {
		return ErrNotStarted
	}
	if s, ok := c.sessions[sessionID]; ok && !s.detached {
		return fmt.Errorf("%w: %s", ErrSessionAttached, sessionID)
	}
	if s, ok := c.byCgroup[cgroupID]; ok && !s.detached {
		return fmt.Errorf("%w: cgroup %d", ErrSessionAttached, cgroupID)
	}

	s := &collSession{id: sessionID, cgroupID: cgroupID}
	c.sessions[sessionID] = s
	c.byCgroup[cgroupID] = s
	if rootPID > 0 {
		c.tracker.TrackRoot(sessionID, rootPID)
	}

	key := binary.NativeEndian.AppendUint64(nil, cgroupID)
	if err := c.loader.UpdateMap(ctx, MapTrackedCgroups, key, make([]byte, 8)); err != nil {
		delete(c.sessions, sessionID)
		delete(c.byCgroup, cgroupID)
		c.tracker.ForgetSession(sessionID)
		return err
	}
	return nil
}

// DetachSession stops collecting for a session. Records already in the ring
// are still attributed for a short grace period.
func (c *LiveCollector) DetachSession(ctx context.Context, sessionID string) error {
	c.mu.Lock()
	s, ok := c.sessions[sessionID]
	if !ok || s.detached {
		c.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrSessionUnknown, sessionID)
	}
	s.detached = true
	c.mu.Unlock()

	key := binary.NativeEndian.AppendUint64(nil, s.cgroupID)
	err := c.loader.DeleteMap(ctx, MapTrackedCgroups, key)
	if errors.Is(err, ErrMapKeyNotFound) {
		err = nil
	}

	time.AfterFunc(detachGrace, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if cur, ok := c.sessions[sessionID]; ok && cur == s {
			delete(c.sessions, sessionID)
		}
		if cur, ok := c.byCgroup[s.cgroupID]; ok && cur == s {
			delete(c.byCgroup, s.cgroupID)
		}
		c.tracker.ForgetSession(sessionID)
	})
	return err
}

// Close detaches probes, stops the drain, and closes Events. Idempotent.
func (c *LiveCollector) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		started := c.started
		cancel := c.cancel
		c.mu.Unlock()

		if cancel != nil {
			cancel()
		}
		err = c.loader.Close()
		if started {
			<-c.done
		} else {
			close(c.out)
		}
	})
	return err
}

// Stats reports collection health.
func (c *LiveCollector) Stats() event.SourceStats { return c.CollectorStats().SourceStats }

// CollectorStats reports collection health in full.
func (c *LiveCollector) CollectorStats() CollectorStats {
	c.mu.Lock()
	n := 0
	for _, s := range c.sessions {
		if !s.detached {
			n++
		}
	}
	var up time.Duration
	if c.started {
		up = c.now().Sub(c.startedAt)
	}
	c.mu.Unlock()

	kd := c.kernelDrops.Load()
	usage := 0.0
	if cap(c.out) > 0 {
		usage = float64(len(c.out)) / float64(cap(c.out))
	}
	return CollectorStats{
		SourceStats: event.SourceStats{
			EventsReceived:  c.received.Load(),
			DroppedEvents:   kd,
			DecodeErrors:    c.decodeErrs.Load(),
			RingBufferUsage: usage,
			Uptime:          up,
		},
		KernelDrops:  kd,
		Backlogged:   time.Since(time.Unix(0, c.waited.Load())) < backlogWindow,
		Unattributed: c.unattributed.Load(),
		EnrichErrors: c.enrichErrs.Load(),
		Sessions:     n,
	}
}

// Decoding a record and looking up its paths is most of the work, and needs no
// other record. A few goroutines do it, so that several agents starting at once
// do not fill the kernel's buffer, and run puts the results back in order.
const (
	maxWorkers = 8
	// maxPrepared bounds the records between the kernel's buffer and run.
	maxPrepared = 1024
)

// prepared is a record on its way to run. ready closes once ev or err is set.
type prepared struct {
	rec   []byte
	ev    *event.Event
	err   error
	ready chan struct{}
}

// feed gives every record its place in line before a worker has it.
func feed(ctx context.Context, raw <-chan []byte, ahead, work chan<- *prepared) {
	defer close(ahead)
	defer close(work)
	for {
		var p *prepared
		select {
		case <-ctx.Done():
			return
		case rec, ok := <-raw:
			if !ok {
				return
			}
			p = &prepared{rec: rec, ready: make(chan struct{})}
		}
		for _, to := range []chan<- *prepared{ahead, work} {
			select {
			case to <- p:
			case <-ctx.Done():
				return
			}
		}
	}
}

func (c *LiveCollector) prepareAll(ctx context.Context, work <-chan *prepared) {
	for p := range work {
		if ctx.Err() != nil {
			return
		}
		c.prepare(ctx, p)
	}
}

// prepare decodes a record and fills in what the host has to say about it.
func (c *LiveCollector) prepare(ctx context.Context, p *prepared) {
	defer close(p.ready)
	if p.ev, p.err = c.decoder.Decode(p.rec); p.err != nil {
		return
	}
	c.mu.Lock()
	known := c.byCgroup[p.ev.Process.CgroupID] != nil
	c.mu.Unlock()
	if !known {
		return
	}
	for _, en := range c.enrichers {
		if err := en.Enrich(ctx, p.ev); err != nil {
			c.enrichErrs.Add(1)
		}
	}
}

// run delivers the records in the order the kernel wrote them.
func (c *LiveCollector) run(ctx context.Context, ahead <-chan *prepared) {
	defer close(c.done)
	defer close(c.out)

	tick := time.NewTicker(c.dropPoll)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			c.pollKernelDrops(ctx)
		case p, ok := <-ahead:
			if !ok {
				return
			}
			select {
			case <-p.ready:
			case <-ctx.Done():
				return
			}
			c.handle(ctx, p.ev, p.err)
		}
	}
}

// pollKernelDrops charges each attached session the records its own processes
// lost to a full ring since the last poll.
func (c *LiveCollector) pollKernelDrops(ctx context.Context) {
	c.pollMu.Lock()
	defer c.pollMu.Unlock()
	n, err := c.loader.ReadCounter(ctx, MapRingbufDrops)
	if err != nil || n <= c.lastKernel {
		return
	}
	delta := n - c.lastKernel
	c.lastKernel = n
	c.kernelDrops.Add(delta)

	c.mu.Lock()
	live := make([]*collSession, 0, len(c.sessions))
	for _, s := range c.sessions {
		if !s.detached {
			live = append(live, s)
		}
	}
	c.mu.Unlock()
	for _, s := range live {
		lost, err := c.lostBy(ctx, s.cgroupID)
		c.mu.Lock()
		switch {
		case s.detached:
		case err != nil:
			// Which session lost them is unknown, so it may be this one.
			s.pending += delta
		case lost > s.kernel:
			s.pending += lost - s.kernel
			s.kernel = lost
		}
		c.mu.Unlock()
	}
}

// lostBy reads how many records a cgroup's processes have lost.
func (c *LiveCollector) lostBy(ctx context.Context, cgroupID uint64) (uint64, error) {
	v, err := c.loader.LookupMap(ctx, MapTrackedCgroups, binary.NativeEndian.AppendUint64(nil, cgroupID))
	if err != nil {
		return 0, err
	}
	if len(v) != 8 {
		return 0, fmt.Errorf("%w: map %q returned %d bytes", ErrMapValueSize, MapTrackedCgroups, len(v))
	}
	return binary.NativeEndian.Uint64(v), nil
}

// chargeAll charges n lost records to every attached session, for a loss
// that cannot be tied to one.
func (c *LiveCollector) chargeAll(n uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.sessions {
		if !s.detached {
			s.pending += n
		}
	}
}

// TakeLoss returns the records lost for a session that no delivered event has
// carried yet, and forgets them. It reads the kernel's counter first, so a
// loss just before the session ended is included.
func (c *LiveCollector) TakeLoss(ctx context.Context, sessionID string) uint64 {
	c.pollKernelDrops(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.sessions[sessionID]
	if s == nil {
		return 0
	}
	n := s.pending
	s.pending = 0
	return n
}

func (c *LiveCollector) handle(ctx context.Context, ev *event.Event, err error) {
	if err != nil {
		// The record names no session once it cannot be decoded.
		c.decodeErrs.Add(1)
		c.chargeAll(1)
		return
	}
	c.received.Add(1)

	c.mu.Lock()
	s := c.byCgroup[ev.Process.CgroupID]
	if s == nil {
		c.mu.Unlock()
		c.unattributed.Add(1)
		return
	}
	s.number(ev)
	c.mu.Unlock()

	p := &ev.Process
	depth := c.tracker.Observe(s.id, p.PID, p.StartTime, p.PPID)
	if depth > 0 {
		p.AncestryDepth = depth
	}
	if p.Executable == "" && ev.Capability != capability.KindProcessExec {
		p.Executable = c.tracker.Executable(p.PID, p.StartTime)
	}

	if ev.Capability == capability.KindProcessExec && p.Executable != "" {
		c.tracker.SetExecutable(p.PID, p.StartTime, p.Executable)
	}
	if obs, err := resolve.Observe(ev); err == nil {
		ev.Observation = obs
	}
	if ev.Capability == capability.KindProcessExit {
		_ = c.tracker.Untrack(p.PID, p.StartTime)
	}

	c.send(ctx, s, ev)
	for _, more := range otherEnds(ev) {
		c.mu.Lock()
		s.number(more)
		c.mu.Unlock()
		if obs, err := resolve.Observe(more); err == nil {
			more.Observation = obs
		}
		c.send(ctx, s, more)
	}
}

// number gives an event its place in the session's stream. The caller holds
// the collector's lock.
func (s *collSession) number(ev *event.Event) {
	s.seq++
	ev.SessionID = s.id
	ev.Sequence = s.seq
	ev.ID = fmt.Sprintf("%s/%d", s.id, s.seq)
}

// send hands an event to the daemon with the losses it has to report, and waits
// for room. The lock is not held, because what makes room may need it.
func (c *LiveCollector) send(ctx context.Context, s *collSession, ev *event.Event) {
	c.mu.Lock()
	ev.Dropped, s.pending = s.pending, 0
	c.mu.Unlock()
	select {
	case c.out <- *ev:
		return
	default:
	}
	c.waited.Store(math.MaxInt64)
	select {
	case c.out <- *ev:
	case <-ctx.Done():
	}
	c.waited.Store(time.Now().UnixNano())
}

// openWriteCreate is O_WRONLY|O_CREAT, the same on every Linux port. It is
// what giving a file a new name amounts to at that name.
const openWriteCreate = 0x1 | 0x40

// otherEnds returns the events that report the rest of an operation on two
// names. An event has one target, and everything downstream - grants, denials,
// sensitivity, policy - judges that target. A rename or a link acts on two: ev
// is judged on the file it takes, and what is returned here on the name it
// fills, as the creation it is. An exchange fills both names, so it is
// reported from each side.
func otherEnds(ev *event.Event) []*event.Event {
	if ev.File == nil || (ev.Capability != capability.KindFileRename && ev.Capability != capability.KindFileLink) {
		return nil
	}
	created := func(at, from string) *event.Event {
		e := *ev
		e.Capability = capability.KindFileCreate
		e.Observation = capability.Observation{}
		// Without a name nothing can judge it, and that is what it says.
		e.File = &event.FilePayload{Path: at, ResolvedPath: at, KernelPath: true, Truncated: at == "",
			Flags: openWriteCreate, Inode: ev.File.Inode, Device: ev.File.Device, MovedFrom: from}
		return &e
	}
	src, dst := ev.File.ResolvedPath, ev.File.NewPath
	out := []*event.Event{created(dst, src)}
	if ev.File.Exchanged {
		back := *ev
		back.Observation = capability.Observation{}
		// The record identifies only the file at the source.
		back.File = &event.FilePayload{Path: dst, ResolvedPath: dst, NewPath: src, KernelPath: true,
			Truncated: dst == "", Exchanged: true}
		out = append(out, &back, created(src, dst))
	}
	return out
}
