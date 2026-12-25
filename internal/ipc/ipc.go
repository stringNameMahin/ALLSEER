// Package ipc defines the control protocol between the daemon and its clients.
//
// ALLSEER runs as three cooperating binaries:
//
//	allseerd     the privileged daemon. Owns eBPF, envelopes, and decisions.
//	allseerctl   the operator CLI. Inspects state, answers approvals.
//	allseer-shim the agent supervisor. Registers a session, launches the agent
//	             under it, and reports exit.
//
// The split exists so the component being governed is not the component doing
// the governing. The shim runs alongside the agent with ordinary privileges;
// the daemon holds the kernel capabilities and makes every decision. An agent
// that subverts its shim can only prevent a session from starting, not widen
// what it is allowed to do.
//
// Transport is a Unix domain socket. Its filesystem permissions are the primary
// access control: anyone who can write to it can create sessions. There is no
// network listener by design, since a governance daemon should not be remotely
// reachable.
package ipc

import (
	"context"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/containment"
	"github.com/stringNameMahin/ALLSEER/internal/intent"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry"

	"github.com/stringNameMahin/ALLSEER/internal/policy"
	"github.com/stringNameMahin/ALLSEER/internal/session"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
	"github.com/stringNameMahin/ALLSEER/pkg/ece"
)

// ProtocolVersion is the control protocol version. Clients and daemon exchange
// it on connect and refuse to proceed on mismatch, because a shim that
// misunderstands the daemon could silently run an agent ungoverned.
const ProtocolVersion = "1"

// Client is the daemon-facing API used by allseerctl and allseer-shim.
type Client interface {
	// --- Session lifecycle --------------------------------------------------

	// CreateSession analyzes intent, generates an envelope, and creates a
	// pending session. Does not start the agent.
	CreateSession(ctx context.Context, req CreateSessionRequest) (*CreateSessionResponse, error)

	// ApproveEnvelope records human approval of a generated envelope.
	ApproveEnvelope(ctx context.Context, req ApproveEnvelopeRequest) error

	// StartSession activates governance and registers the process tree root.
	// The shim calls this before exec'ing the agent, so no instruction runs
	// unobserved.
	StartSession(ctx context.Context, sessionID string, rootPID int32) error

	// EndSession finalizes a session and returns it with its outcome and
	// summary.
	EndSession(ctx context.Context, sessionID string, exitCode int) (*session.Session, error)

	// CancelSession ends a session its owner no longer wants: one whose agent
	// never started, or a running one, whose process tree is killed.
	CancelSession(ctx context.Context, sessionID, reason string) (*session.Session, error)

	// --- Inspection ---------------------------------------------------------

	GetSession(ctx context.Context, sessionID string) (*session.Session, error)
	ListSessions(ctx context.Context, f session.Filter) ([]*session.Session, error)
	GetEnvelope(ctx context.Context, sessionID string) (*ece.Envelope, error)

	// StreamDecisions returns a live decision feed, which is what drives the
	// CLI's real-time view.
	StreamDecisions(ctx context.Context, sessionID string) (<-chan decision.Decision, error)

	// --- Approvals ----------------------------------------------------------

	// PendingApprovals lists outstanding approval requests.
	PendingApprovals(ctx context.Context) ([]decision.ApprovalRequest, error)

	// RespondApproval answers a pending request.
	RespondApproval(ctx context.Context, resp decision.ApprovalResponse) error

	// StreamApprovals delivers approval requests as they are raised.
	StreamApprovals(ctx context.Context) (<-chan decision.ApprovalRequest, error)

	// --- Administration -----------------------------------------------------

	// Status reports daemon health.
	Status(ctx context.Context) (*StatusResponse, error)

	// ReloadPolicy reloads the rule set from disk.
	ReloadPolicy(ctx context.Context) error

	// ListLeftovers lists the session cgroups an earlier daemon left behind
	// with processes in them. Root only.
	ListLeftovers(ctx context.Context) ([]LeftoverInfo, error)

	// ThawLeftover resumes a leftover's processes, which then run with nothing
	// governing them. Root only.
	ThawLeftover(ctx context.Context, name string) error

	// KillLeftover kills every process in a leftover and removes its cgroup.
	// Root only.
	KillLeftover(ctx context.Context, name string) error

	// Close releases the connection.
	Close() error
}

// Server handles client requests. Implemented by the daemon.
type Server interface {
	// Serve accepts connections until ctx is cancelled.
	Serve(ctx context.Context) error

	// Shutdown stops accepting and drains in-flight requests.
	Shutdown(ctx context.Context) error
}

// CreateSessionRequest asks the daemon to prepare a governed session.
type CreateSessionRequest struct {
	// Prompt is the task. Empty means the agent is started to work with, and
	// the envelope comes from its profile and the workspace alone.
	Prompt        string `json:"prompt"`
	WorkspaceRoot string `json:"workspace_root"`

	// Mode overrides the configured default enforcement mode. The daemon may
	// refuse to weaken its configured mode; a client asking for monitor mode on
	// an enforce-configured daemon must not get it.
	Mode policy.Mode `json:"mode,omitempty"`

	// AgentIdentity names the agent that will run.
	AgentIdentity string `json:"agent_identity,omitempty"`

	// Profile names the agent profile to use. Empty picks it by
	// AgentIdentity, "none" uses none.
	Profile string `json:"profile,omitempty"`

	// Workspace is the structural context the shim gathered: languages, build
	// systems, top-level names. Never file contents.
	Workspace intent.WorkspaceContext `json:"workspace"`
}

// CreateSessionResponse returns the prepared session.
type CreateSessionResponse struct {
	SessionID string `json:"session_id"`

	// Envelope is the generated envelope, returned so the caller can show it to
	// a human before approval.
	Envelope *ece.Envelope `json:"envelope"`

	// RequiresApproval reports whether execution is blocked pending sign-off.
	RequiresApproval bool `json:"requires_approval"`

	// Mode is the enforcement mode the session runs in, which can be stricter
	// than the one asked for.
	Mode policy.Mode `json:"mode"`

	// Agent is the title of the agent profile in use, empty without one.
	Agent string `json:"agent,omitempty"`

	// Environment is what the profile sets for the agent unless the user
	// already did, and EnvironmentReason what it changes.
	Environment       map[string]string `json:"environment,omitempty"`
	EnvironmentReason string            `json:"environment_reason,omitempty"`

	// Warnings are non-fatal concerns raised during generation: low analyzer
	// confidence, ambiguities, or grants for capabilities no probe can observe.
	Warnings []string `json:"warnings,omitempty"`
}

// ApproveEnvelopeRequest records human sign-off.
type ApproveEnvelopeRequest struct {
	SessionID string `json:"session_id"`
	Approved  bool   `json:"approved"`

	// Modifications lists edits the approver made to the envelope. Tracked
	// because systematic edits are the clearest signal that generation is
	// miscalibrated.
	Modifications []string `json:"modifications,omitempty"`

	// Method says how the approval was given: ApprovedOnTerminal or
	// ApprovedByFlag. It is the caller's word, and is recorded.
	Method string `json:"method,omitempty"`

	Reason string `json:"reason,omitempty"`
}

const (
	// ApprovedOnTerminal: a person typed yes.
	ApprovedOnTerminal = "terminal"
	// ApprovedByFlag: the agent was started with approval given in advance.
	ApprovedByFlag = "--yes"
)

// StatusResponse reports daemon health.
// SelfTestResult is what the daemon's startup self-test established about the
// probe a governed session depends on most.
//
// Attached is not the same as working. A kernel update once left every probe
// in this object attached while the open probe's entry side stopped running,
// so a denied credential read produced no record and status still read as
// healthy. The self-test closes that by performing an open the critical probe
// alone can report and waiting for its record.
type SelfTestResult struct {
	// Passed is true only when the expected record arrived, from the expected
	// probe, with the expected outcome, inside the deadline.
	Passed bool `json:"passed"`

	// Probe names the program family the check proves, e.g. "openat".
	Probe string `json:"probe"`

	// Proved is every probe family the last check saw report.
	Proved []string `json:"proved,omitempty"`

	// Detail says what was checked, or why the check failed.
	Detail string `json:"detail"`

	// Latency is how long the record took to arrive.
	Latency time.Duration `json:"latency_ns"`

	// At is when the check completed.
	At time.Time `json:"at"`
}

// LeftoverInfo describes a session cgroup an earlier daemon left behind.
type LeftoverInfo struct {
	// Name is the cgroup's name, which was the dead session's ID.
	Name string `json:"name"`

	// Frozen reports whether its processes are stopped. A thawed leftover, or
	// one the startup sweep could not freeze, is running ungoverned.
	Frozen bool `json:"frozen"`

	PIDs []int32 `json:"pids"`

	// Users are the owners of those processes.
	Users []string `json:"users"`
}

// LeftoverRequest names one leftover.
type LeftoverRequest struct {
	Name string `json:"name"`
}

type StatusResponse struct {
	Version         string `json:"version"`
	ProtocolVersion string `json:"protocol_version"`

	// Uptime in seconds.
	Uptime float64 `json:"uptime"`

	// ActiveSessions is the current governed session count.
	ActiveSessions int `json:"active_sessions"`

	// Mode is the configured default enforcement mode.
	Mode policy.Mode `json:"mode"`

	// SelfTest is the latest check that the critical probes actually report.
	// It runs at startup and is repeated while sessions are live.
	SelfTest SelfTestResult `json:"self_test"`

	// RefusedRequests counts control requests rejected because the caller was
	// itself a governed process, or could not be located.
	RefusedRequests int `json:"refused_requests"`

	// AuditErrors counts records that failed to reach the audit log. Above
	// zero, the log is missing decisions or session records.
	AuditErrors uint64 `json:"audit_errors"`

	// Leftovers counts session cgroups an earlier daemon left behind with
	// processes in them. See allseerctl leftovers.
	Leftovers int `json:"leftovers"`

	// LoopLag is how long ago the dispatch loop last ran. Every event is judged
	// on that loop, so a large value means nothing is being governed.
	LoopLag time.Duration `json:"loop_lag_ns"`

	// TelemetryHealthy reports whether the attribution floor is attached, the
	// latest self-test passed and the dispatch loop is running. Probes merely being attached is not enough.
	// False means the daemon is running but governing nothing, the most
	// dangerous state the system can be in because it looks fine.
	TelemetryHealthy bool `json:"telemetry_healthy"`

	ProbesAttached int `json:"probes_attached"`

	// EnforcerMechanism names the active enforcement method, so an operator can
	// tell at a glance whether "block" actually blocks.
	EnforcerMechanism string `json:"enforcer_mechanism"`

	// DroppedEvents is the cumulative telemetry loss count.
	DroppedEvents uint64 `json:"dropped_events"`

	// Coverage is what the attached probes can and cannot observe.
	Coverage telemetry.Coverage `json:"coverage"`

	// Collector is the live collector's loss and attribution accounting.
	Collector telemetry.CollectorStats `json:"collector"`

	// SkippedRuns counts probe runs the kernel left out because the same probe
	// was at work on that CPU, for every process on the computer. What such a
	// run would have reported is mostly recovered or was of no session.
	SkippedRuns uint64 `json:"skipped_runs"`

	// Dispatch is the routing accounting, including events no session owned.
	Dispatch session.DispatchStats `json:"dispatch"`

	// Containment reports which whole-tree actions the host supports.
	Containment containment.Capabilities `json:"containment"`

	// PolicyVersion identifies the loaded rules.
	PolicyVersion string `json:"policy_version,omitempty"`

	// AgentProfiles names the agents the daemon knows.
	AgentProfiles []string `json:"agent_profiles,omitempty"`

	// WeakenedSafeguards are protections the loaded rules do not provide in the
	// default mode. With any, protection is not full.
	WeakenedSafeguards []string `json:"weakened_safeguards,omitempty"`

	// UnwatchedRules are loaded rules about operations nothing observes, so
	// they never apply.
	UnwatchedRules []string `json:"unwatched_rules,omitempty"`

	// Enforcer is what the active enforcer can actually do.
	Enforcer decision.EnforcerCapabilities `json:"enforcer"`
}

// StartSessionRequest binds a launched process tree to a ready session.
type StartSessionRequest struct {
	SessionID string `json:"session_id"`
	RootPID   int32  `json:"root_pid"`
}

// EndSessionRequest finalizes a session.
type EndSessionRequest struct {
	SessionID string `json:"session_id"`
	ExitCode  int    `json:"exit_code"`
}

// CancelSessionRequest ends a session before its agent finishes.
type CancelSessionRequest struct {
	SessionID string `json:"session_id"`
	Reason    string `json:"reason,omitempty"`
}

// SessionRequest names one session.
type SessionRequest struct {
	SessionID string `json:"session_id"`
}

// Error is a structured protocol error.
type Error struct {
	Code    ErrorCode `json:"code"`
	Message string    `json:"message"`
	Details string    `json:"details,omitempty"`
}

func (e *Error) Error() string { return e.Message }

// ErrorCode classifies protocol errors.
type ErrorCode string

const (
	ErrCodeInvalidRequest   ErrorCode = "invalid_request"
	ErrCodeSessionNotFound  ErrorCode = "session_not_found"
	ErrCodeEnvelopeNotFound ErrorCode = "envelope_not_found"
	ErrCodeNotApproved      ErrorCode = "not_approved"
	ErrCodeAlreadyStarted   ErrorCode = "already_started"
	ErrCodeAnalysisFailed   ErrorCode = "analysis_failed"
	ErrCodeTelemetryFailed  ErrorCode = "telemetry_failed"
	ErrCodePermissionDenied ErrorCode = "permission_denied"
	ErrCodeVersionMismatch  ErrorCode = "version_mismatch"
	ErrCodeInternal         ErrorCode = "internal"
	// ErrCodeStalled means the daemon answered but has stopped judging events.
	ErrCodeStalled ErrorCode = "stalled"
	// ErrCodeBusy means a limit was reached; the same call can succeed later.
	ErrCodeBusy ErrorCode = "busy"
)

// TODO(ipc): choose the wire format. Leaning newline-delimited JSON over the
// Unix socket: no dependency, debuggable with socat, and the request rate is
// low because only session lifecycle crosses this boundary, never events.
// TODO(ipc): implement SO_PEERCRED peer identification so the daemon knows
// which user made a request rather than trusting the request to say.
// TODO(ipc): define the streaming protocol for decisions and approvals,
// including what happens when a slow client stalls a stream.
// TODO(ipc): decide whether the shim must authenticate beyond socket
// permissions. On a single-user workstation permissions are probably enough; on
// a shared host they are not.
// TODO(ipc): specify daemon-unavailable behavior for the shim. Refusing to
// launch is fail-closed and correct; launching ungoverned would quietly undo
// the entire system.
