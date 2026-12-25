// Package daemon composes the governance runtime: live telemetry, per-session
// pipelines, the audit trail, session cgroups, and the control socket.
//
// One goroutine owns every session's tracking state. Events are dispatched on
// it, and any lifecycle step that reads that state (ending a session) is run on
// it too, through the control channel, so the single-writer rule MemoryState
// relies on holds without a lock.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/adapter"
	"github.com/stringNameMahin/ALLSEER/internal/config"
	"github.com/stringNameMahin/ALLSEER/internal/containment"
	"github.com/stringNameMahin/ALLSEER/internal/envelope"
	"github.com/stringNameMahin/ALLSEER/internal/intent"
	"github.com/stringNameMahin/ALLSEER/internal/ipc"
	"github.com/stringNameMahin/ALLSEER/internal/pipeline"
	"github.com/stringNameMahin/ALLSEER/internal/policy"
	"github.com/stringNameMahin/ALLSEER/internal/session"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry"
	"github.com/stringNameMahin/ALLSEER/internal/validator"
	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
	"github.com/stringNameMahin/ALLSEER/pkg/event"
)

// ErrTelemetryLost means the event stream ended while the daemon was running.
var ErrTelemetryLost = errors.New("daemon: the telemetry stream ended; governance cannot continue")

// ErrProbesSilent means the probes stopped reporting while the daemon was
// running.
var ErrProbesSilent = errors.New("daemon: the probes stopped reporting; governance cannot continue")

// Telemetry is the live event source plus session attachment.
type Telemetry interface {
	event.Source
	AttachCgroup(ctx context.Context, sessionID string, cgroupID uint64, rootPID int32) error
	DetachSession(ctx context.Context, sessionID string) error
	Coverage() telemetry.Coverage
	CollectorStats() telemetry.CollectorStats
	SkippedRuns() uint64
	// TakeLoss returns the records lost for a session that no event has
	// reported yet, and forgets them.
	TakeLoss(ctx context.Context, sessionID string) uint64
}

// SessionGroup is one session's cgroup.
type SessionGroup interface {
	CgroupID() uint64
	Adopt(pid int) error
	Freeze(ctx context.Context) error
	Thaw(ctx context.Context) error
	Kill(ctx context.Context) error
	Populated() (bool, error)
	Remove() error
}

// Groups creates session cgroups.
type Groups interface {
	Create(sessionID string) (SessionGroup, error)
	Capabilities() containment.Capabilities
	// Governed reports whether pid is inside a session cgroup this daemon
	// owns, and which session holds it when that is known.
	Governed(pid int32) (sid string, governed bool, err error)
	// Leftover opens a session cgroup an earlier daemon left behind.
	Leftover(name string) (LeftoverGroup, error)
}

// AuditTrail is the durable record: every decision, and the session-level
// records that frame them, in one stream.
type AuditTrail interface {
	decision.Sink
	decision.RecordSink
}

// Host answers questions about local processes and users.
type Host interface {
	// Process returns the parent PID and real UID of pid.
	Process(pid int32) (ppid int32, uid uint32, err error)
	// Home returns a user's home directory, or "" when unknown.
	Home(uid uint32) string
	// UserName returns a user's login name.
	UserName(uid uint32) string
}

// Options assembles a daemon.
type Options struct {
	Config    *config.Config
	Telemetry Telemetry
	Groups    Groups
	Host      Host
	Policy    pipeline.PolicyEngine
	// PolicyVersion identifies the loaded rules in the audit log.
	PolicyVersion string

	// UnwatchedRules are the loaded rules no probe can make apply.
	UnwatchedRules []string
	Risk           pipeline.RiskEngine
	// Audit receives every decision and session record. Required: a daemon
	// does not govern without an audit trail.
	Audit AuditTrail
	// Resolvers are the DNS servers granted to sessions that need the network.
	Resolvers []string
	// Agents are the known agent profiles. Nil means none.
	Agents *adapter.Set
	Logger *slog.Logger
	Now    func() time.Time
	// EndSettle is how long EndSession waits for in-flight events.
	EndSettle time.Duration
	// OrphanGrace is how long an emptied session waits for its shim.
	OrphanGrace time.Duration
	Version     string

	// Prober starts the process the startup self-test opens a file from. Nil
	// makes SelfTest fail, and sessions are refused until it passes.
	Prober Prober

	// SelfTestTimeout bounds the self-test's wait for its record. Zero uses
	// DefaultSelfTestTimeout.
	SelfTestTimeout time.Duration

	// HealthEvery and HealthTimeout pace the self-test repeated while sessions
	// are live. Zero uses DefaultHealthEvery and DefaultHealthTimeout.
	HealthEvery   time.Duration
	HealthTimeout time.Duration

	// Alive is called from the dispatch loop once a second for as long as the
	// loop runs. It must not block.
	Alive func()

	// Leftovers is what the startup sweep found: the session cgroups an
	// earlier daemon left with processes in them, and which it froze.
	Leftovers containment.SweepResult

	// KeepEnded is how many ended sessions stay queryable. Zero means
	// session.DefaultKeepEnded.
	KeepEnded int
}

type sessionInfo struct {
	owner      ipc.Peer
	group      SessionGroup
	created    time.Time
	emptySince time.Time
	ending     bool
	agent      *adapter.Profile
}

// Daemon is the governance runtime.
type Daemon struct {
	cfg     *config.Config
	tel     Telemetry
	groups  Groups
	host    Host
	audit   AuditTrail
	log     *slog.Logger
	now     func() time.Time
	settle  time.Duration
	orphan  time.Duration
	version string

	policy        policy.Evaluator
	policyVersion string
	unwatched     []string

	resolvers []string
	agents    *adapter.Set

	analyzer  intent.Analyzer
	sanitizer intent.Sanitizer
	generator envelope.RuleGenerator
	sealer    envelope.DigestSealer
	manager   *session.MemoryManager
	dispatch  *session.Dispatcher
	hub       *hub
	enforcer  *Enforcer
	approvals *approvals

	control chan func()
	started time.Time

	// Owned by the dispatch goroutine: the sessions being ended, how many
	// events have been handled, and whether the stream has closed.
	draining     map[string]*drain
	handled      uint64
	eventsClosed bool

	// refusals counts control requests rejected because the caller was itself
	// governed, or could not be located.
	refusals int

	prober          Prober
	selfTestTimeout time.Duration

	healthEvery   time.Duration
	healthTimeout time.Duration
	health        health
	// checks counts health checks still being cleaned up.
	checks sync.WaitGroup
	alive  func()
	// lastTurn is when the dispatch loop last ran, in Unix nanoseconds.
	lastTurn atomic.Int64

	mu       sync.Mutex
	sessions map[string]*sessionInfo

	// slots guards creating and creatingBy: the sessions being created now,
	// counted against the caps until the manager holds them. Never taken
	// while holding mu.
	slots      sync.Mutex
	creating   int
	creatingBy map[uint32]int

	// leftovers names the session cgroups an earlier daemon left behind that
	// still exist. Guarded by mu.
	leftovers map[string]bool

	sinkErrors uint64

	// selfTestResult is the latest self-test's outcome. Sessions are refused
	// until it records a pass. Guarded by mu.
	selfTestResult ipc.SelfTestResult
}

// New validates options and builds a daemon. Telemetry must already be
// started: a daemon is never constructed around probes that did not attach.
func New(o Options) (*Daemon, error) {
	switch {
	case o.Config == nil:
		return nil, errors.New("daemon: config is required")
	case o.Telemetry == nil:
		return nil, errors.New("daemon: telemetry is required")
	case o.Groups == nil:
		return nil, errors.New("daemon: session cgroups are required")
	case o.Host == nil:
		return nil, errors.New("daemon: host access is required")
	case o.Policy == nil || o.Risk == nil:
		return nil, errors.New("daemon: policy and risk engines are required")
	case o.Audit == nil:
		return nil, errors.New("daemon: an audit sink is required")
	}
	cov := o.Telemetry.Coverage()
	if !cov.FloorIntact {
		return nil, telemetry.ErrTelemetryFloor
	}
	if dark := cov.UnobservableCore(); len(dark) > 0 {
		return nil, fmt.Errorf("%w: %v", telemetry.ErrCoreUnobservable, dark)
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	logger := o.Logger
	if logger == nil {
		logger = slog.Default()
	}
	settle := o.EndSettle
	if settle <= 0 {
		settle = 300 * time.Millisecond
	}
	orphan := o.OrphanGrace
	if orphan <= 0 {
		orphan = 5 * time.Second
	}
	selfTestTimeout := o.SelfTestTimeout
	if selfTestTimeout <= 0 {
		selfTestTimeout = DefaultSelfTestTimeout
	}
	healthEvery, healthTimeout := o.HealthEvery, o.HealthTimeout
	if healthEvery <= 0 {
		healthEvery = DefaultHealthEvery
	}
	if healthTimeout <= 0 {
		healthTimeout = DefaultHealthTimeout
	}

	d := &Daemon{
		cfg:       o.Config,
		tel:       o.Telemetry,
		groups:    o.Groups,
		host:      o.Host,
		audit:     o.Audit,
		log:       logger,
		now:       now,
		settle:    settle,
		orphan:    orphan,
		version:   o.Version,
		resolvers: o.Resolvers,
		agents:    o.Agents,

		policy:        o.Policy,
		policyVersion: o.PolicyVersion,
		unwatched:     o.UnwatchedRules,

		prober:          o.Prober,
		selfTestTimeout: selfTestTimeout,
		healthEvery:     healthEvery,
		healthTimeout:   healthTimeout,
		alive:           o.Alive,
		selfTestResult: ipc.SelfTestResult{
			Probe:  SelfTestProbe,
			Detail: "the startup self-test has not run",
		},
		analyzer:  intent.NewRuleAnalyzer(),
		generator: envelope.RuleGenerator{Limits: envelope.Limits{MaxGrants: o.Config.Envelope.MaxGrants}},
		hub:       newHub(),
		control:   make(chan func(), 64),
		started:   now(),
		sessions:  make(map[string]*sessionInfo),
		leftovers: make(map[string]bool),

		creatingBy: make(map[uint32]int),
		draining:   make(map[string]*drain),
	}
	var stateCfg session.Config
	if r, ok := o.Risk.(interface{ IsCredentialAccess(*event.Event) bool }); ok {
		stateCfg.Retain = r.IsCredentialAccess
	}
	d.manager = session.NewManager(session.ManagerConfig{
		StateConfig:     stateCfg,
		RequireApproval: o.Config.Envelope.RequireApproval,
		DefaultMode:     o.Config.Policy.DefaultMode,
		Supervisor:      supervisor{d: d},
		Now:             now,
		KeepEnded:       o.KeepEnded,
		OnEvict:         d.forget,
	})
	d.enforcer = newEnforcer(d)
	d.approvals = newApprovals(d)
	if o.Config.Intent.EnableSanitizer {
		d.sanitizer = intent.RuleSanitizer{}
	}

	disp, err := session.NewDispatcher(session.DispatchConfig{
		Registry: d.manager,
		Factory: func(b session.Binding) (session.EventProcessor, error) {
			return pipeline.NewWithRisk(pipeline.Config{
				Session: pipeline.Session{ID: b.SessionID, Envelope: b.Envelope, Mode: b.Mode, State: b.State},
				Now:     now,
			}, validator.NewValidator(), o.Risk, o.Policy)
		},
		Sink: sinkFunc(d.emit),
	})
	if err != nil {
		return nil, err
	}
	d.dispatch = disp
	d.noteLeftovers(o.Leftovers)
	return d, nil
}

// Manager exposes the session manager for inspection.
func (d *Daemon) Manager() *session.MemoryManager { return d.manager }

type sinkFunc func(context.Context, decision.Decision) error

func (f sinkFunc) Emit(ctx context.Context, dec decision.Decision) error { return f(ctx, dec) }
func (f sinkFunc) Flush(context.Context) error                           { return nil }

// emit records a decision, acts on it, and publishes it. Runs on the dispatch
// goroutine.
func (d *Daemon) emit(ctx context.Context, dec decision.Decision) error {
	dec = d.enforcer.react(ctx, dec)
	err := d.audit.Emit(ctx, dec)
	if err != nil {
		d.mu.Lock()
		d.sinkErrors++
		d.mu.Unlock()
		d.log.Error("audit write failed", "session", dec.SessionID, "decision", dec.ID, "err", err)
		d.auditLost(dec.SessionID, err)
	}
	owner, known := d.ownerOf(dec.SessionID)
	d.hub.publish(dec, owner, known)
	return err
}

// ownerOf returns the UID that owns a session.
func (d *Daemon) ownerOf(sid string) (uint32, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if info := d.sessions[sid]; info != nil {
		return info.owner.UID, true
	}
	return 0, false
}

// record writes a session-level record. A failed write is counted and logged
// like a failed decision write; the caller decides what it means.
func (d *Daemon) record(ctx context.Context, r decision.Record) error {
	err := d.audit.EmitRecord(ctx, r)
	if err != nil {
		d.mu.Lock()
		d.sinkErrors++
		d.mu.Unlock()
		d.log.Error("audit write failed", "record", r.RecordKind(), "err", err)
	}
	return err
}

// Run dispatches events until ctx ends or the telemetry stream ends. The
// second is a failure, and so are probes that stop reporting: every active
// session is ended as failed and its process tree killed, because it can no
// longer be observed.
func (d *Daemon) Run(ctx context.Context) error {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	events := d.tel.Events()
	for {
		var pump <-chan time.Time
		if len(d.draining) > 0 {
			pump = time.After(drainEvery)
		}
		d.lastTurn.Store(time.Now().UnixNano())
		select {
		case <-ctx.Done():
			return nil
		case fn := <-d.control:
			fn()
		case <-tick.C:
			if d.alive != nil {
				d.alive()
			}
			d.reapOrphans(ctx)
			if err := d.checkHealth(ctx); err != nil {
				d.failAll(context.Background(), "the probes stopped reporting: "+err.Error())
				return fmt.Errorf("%w: %v", ErrProbesSilent, err)
			}
		case <-pump:
		case e, ok := <-events:
			if !ok {
				d.eventsClosed = true
				d.failAll(context.Background(), "telemetry stream ended")
				return ErrTelemetryLost
			}
			d.handleEvent(ctx, &e)
		}
		d.pumpDrains(ctx, false)
	}
}

func (d *Daemon) handleEvent(ctx context.Context, e *event.Event) {
	d.handled++
	if d.observeCheck(e) {
		return
	}
	if dr := d.draining[e.SessionID]; dr != nil {
		dr.last, dr.mark = time.Now(), 0
	}
	if e.Dropped > 0 && d.cfg.Telemetry.FailClosedOnDrop {
		d.log.Warn("telemetry gap in session", "session", e.SessionID, "dropped", e.Dropped)
	}
	_, _ = d.dispatch.Dispatch(ctx, e)
	if e.Dropped > 0 && d.cfg.Telemetry.FailClosedOnDrop && e.SessionID != "" {
		d.failSession(ctx, e.SessionID, fmt.Sprintf("telemetry lost %d records and fail_closed_on_drop is set", e.Dropped))
	}
}

// onLoop runs fn on the dispatch goroutine and waits for it.
func (d *Daemon) onLoop(ctx context.Context, fn func()) error {
	done := make(chan struct{})
	select {
	case d.control <- func() { fn(); close(done) }:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// forget drops what the daemon kept for a session the manager evicted.
func (d *Daemon) forget(sid string) {
	d.mu.Lock()
	delete(d.sessions, sid)
	d.mu.Unlock()
}

func (d *Daemon) failSession(ctx context.Context, sid, reason string) {
	s, err := d.manager.Get(ctx, sid)
	if err != nil || session.IsTerminal(s.State) {
		return
	}
	d.beginEnd(ctx, sid, session.StateFailed, reason)
}

// failAll ends every live session as failed and waits for their last events.
func (d *Daemon) failAll(ctx context.Context, reason string) {
	list, _ := d.manager.List(ctx, session.Filter{})
	for _, s := range list {
		if !session.IsTerminal(s.State) {
			d.beginEnd(ctx, s.ID, session.StateFailed, reason)
		}
	}
	d.drainAll(ctx)
}

// Shutdown ends every live session as failed and kills its tree. An agent is
// never left running ungoverned or frozen when the daemon goes away.
func (d *Daemon) Shutdown(ctx context.Context) {
	d.failAll(ctx, "daemon shut down")
	d.endCheck()
	d.checks.Wait()
	_ = d.audit.Flush(ctx)
	d.hub.closeAll()
}

// reapOrphans ends active sessions whose process tree has been empty for
// longer than the shim's grace, for a shim that died without ending them, and
// sessions whose agent was never started in time. An unstarted session holds
// a slot under the caps and an approved envelope nobody is using.
func (d *Daemon) reapOrphans(ctx context.Context) {
	now := d.now()
	ttl := d.unstartedTTL()
	d.mu.Lock()
	var due, stale []string
	for sid, info := range d.sessions {
		if info.ending {
			continue
		}
		if info.group == nil {
			if !info.created.IsZero() && now.Sub(info.created) >= ttl {
				stale = append(stale, sid)
			}
			continue
		}
		pop, err := info.group.Populated()
		if err != nil || pop {
			info.emptySince = time.Time{}
			continue
		}
		if info.emptySince.IsZero() {
			info.emptySince = now
			continue
		}
		if now.Sub(info.emptySince) >= d.orphan {
			info.ending = true
			due = append(due, sid)
		}
	}
	d.mu.Unlock()
	for _, sid := range due {
		if s, err := d.manager.Get(ctx, sid); err == nil && !session.IsTerminal(s.State) {
			d.beginEnd(ctx, sid, session.StateCompleted, "process tree exited and no shim ended the session")
		}
	}
	for _, sid := range stale {
		s, err := d.manager.Get(ctx, sid)
		if err != nil || session.IsTerminal(s.State) || s.State == session.StateActive || s.State == session.StateSuspended {
			continue
		}
		d.beginEnd(ctx, sid, session.StateTerminated,
			fmt.Sprintf("the agent was not started within %s of the session being created", ttl))
	}
}

func (d *Daemon) unstartedTTL() time.Duration {
	if t := d.cfg.Daemon.UnstartedSessionTTL; t > 0 {
		return t
	}
	return 10 * time.Minute
}

// observableCatalog is the catalog an envelope is generated against: the
// kinds the attached probes actually observe.
func (d *Daemon) observableCatalog() capability.Catalog {
	return capability.NewCatalog(d.tel.Coverage().Observable...)
}
