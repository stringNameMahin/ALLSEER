// Package config defines ALLSEER's configuration surface.
//
// Configuration is layered: defaults, then file, then environment, then command
// line, with later layers overriding earlier ones. That ordering is
// conventional; one rule here is not. Security-relevant settings may only be
// restricted by later layers, never relaxed. An environment variable must not
// be able to downgrade a system configured for enforce mode into monitor mode,
// because the environment is what a compromised agent is best positioned to
// influence.
//
// Configuration and policy rules are read once, when the daemon starts. A
// change takes effect after a restart.
package config

import (
	"context"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/policy"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry"
)

// Config is the complete daemon configuration.
type Config struct {
	Daemon    DaemonConfig     `json:"daemon" yaml:"daemon"`
	Telemetry telemetry.Config `json:"telemetry" yaml:"telemetry"`
	Intent    IntentConfig     `json:"intent" yaml:"intent"`
	Envelope  EnvelopeConfig   `json:"envelope" yaml:"envelope"`
	Risk      RiskConfig       `json:"risk" yaml:"risk"`
	Policy    PolicyConfig     `json:"policy" yaml:"policy"`
	Audit     AuditConfig      `json:"audit" yaml:"audit"`
	Logging   LoggingConfig    `json:"logging" yaml:"logging"`
}

// DaemonConfig configures the daemon process.
type DaemonConfig struct {
	// SocketPath is the control socket the CLI and shim connect to. Its
	// permissions are a security boundary: anyone who can write to it can
	// create sessions and therefore define what an agent is allowed to do.
	SocketPath string `json:"socket_path" yaml:"socket_path"`

	// SocketMode is the Unix permission bits for the socket.
	SocketMode uint32 `json:"socket_mode" yaml:"socket_mode"`

	MaxConcurrentSessions int `json:"max_concurrent_sessions" yaml:"max_concurrent_sessions"`

	// MaxSessionsPerUser bounds one user's live sessions, so no one user can
	// hold every slot. Root is not bound by it.
	MaxSessionsPerUser int `json:"max_sessions_per_user" yaml:"max_sessions_per_user"`

	// UnstartedSessionTTL is how long a session may wait for its agent to be
	// started before it is ended. It covers the envelope approval prompt.
	UnstartedSessionTTL time.Duration `json:"unstarted_session_ttl" yaml:"unstarted_session_ttl"`

	// DropPrivileges lowers privileges after eBPF programs are loaded. Loading
	// needs CAP_BPF and CAP_SYS_ADMIN; steady-state operation does not, and
	// keeping them is a standing risk for nothing.
	DropPrivileges bool `json:"drop_privileges" yaml:"drop_privileges"`

	// RunAsUser is the user to drop to when DropPrivileges is set.
	RunAsUser string `json:"run_as_user,omitempty" yaml:"run_as_user,omitempty"`
}

// IntentConfig configures intent analysis.
type IntentConfig struct {
	// Analyzer selects the implementation. "rules" is the only one built.
	Analyzer string `json:"analyzer" yaml:"analyzer"`

	// EnableSanitizer runs prompt-injection detection before analysis.
	EnableSanitizer bool `json:"enable_sanitizer" yaml:"enable_sanitizer"`

	// RetainPrompt keeps the user's prompt verbatim in the sealed envelope,
	// and so in the session and the audit log. Off by default: the prompt is
	// analyzed in memory and dropped once the envelope is generated, because
	// a prompt can hold anything a user pasted into it.
	RetainPrompt bool `json:"retain_prompt" yaml:"retain_prompt"`
}

// EnvelopeConfig configures ECE generation.
type EnvelopeConfig struct {
	// ProfileDir holds one file per agent ALLSEER knows, in the format of
	// configs/profiles/claude.yaml. Empty means no agent is known.
	ProfileDir string `json:"profile_dir" yaml:"profile_dir"`

	// RequireApproval demands human sign-off before any envelope takes effect.
	RequireApproval bool `json:"require_approval" yaml:"require_approval"`

	// DefaultTTL is how long an envelope derived from a task lasts.
	DefaultTTL time.Duration `json:"default_ttl" yaml:"default_ttl"`

	// InteractiveTTL is how long one lasts when the agent was started without
	// a task, for a person to work with.
	InteractiveTTL time.Duration `json:"interactive_ttl" yaml:"interactive_ttl"`

	MaxGrants int `json:"max_grants" yaml:"max_grants"`
}

// RiskConfig configures risk scoring.
type RiskConfig struct {
	// SensitivityPath is the resource sensitivity list the risk engine loads,
	// in the format of configs/sensitivity.default.yaml.
	SensitivityPath string `json:"sensitivity_path" yaml:"sensitivity_path"`
}

// PolicyConfig configures the policy engine.
type PolicyConfig struct {
	// RuleSetPath is the active rule set file.
	RuleSetPath string `json:"rule_set_path" yaml:"rule_set_path"`

	// DefaultMode is the enforcement posture when a session does not specify
	// one. Defaults to interactive: risky actions freeze the agent and ask its
	// owner, so nothing is contained without a human decision or a timeout.
	// monitor is the opt-in for evaluation, enforce for unattended runs.
	DefaultMode policy.Mode `json:"default_mode" yaml:"default_mode"`

	// ApprovalTimeout bounds how long to wait for a human answer.
	ApprovalTimeout time.Duration `json:"approval_timeout" yaml:"approval_timeout"`

	// ApprovalTimeoutAction is applied when no one answers in time. Only
	// "deny" is accepted; the key exists so a file can say so.
	ApprovalTimeoutAction string `json:"approval_timeout_action" yaml:"approval_timeout_action"`
}

// AuditConfig configures decision recording.
type AuditConfig struct {
	Path string `json:"path" yaml:"path"`

	// Format is "jsonl" or "cbor".
	Format string `json:"format" yaml:"format"`

	// RecordAllEvents logs every event, not just violations. Expensive, and
	// necessary for research analysis and replay-based development.
	RecordAllEvents bool `json:"record_all_events" yaml:"record_all_events"`

	// MaxSizeMB rotates the log before it would grow past this size: the file
	// is renamed to path.1, older ones move up one, and a new file starts.
	// Zero disables rotation.
	MaxSizeMB int `json:"max_size_mb" yaml:"max_size_mb"`

	// MaxFiles is how many rotated files are kept; the oldest beyond it is
	// deleted. Zero keeps every rotated file.
	MaxFiles int `json:"max_files" yaml:"max_files"`

	RetentionDays int `json:"retention_days" yaml:"retention_days"`

	// SyncWrites forces fsync per record. Slower, but without it a crash loses
	// exactly the records most likely to matter.
	SyncWrites bool `json:"sync_writes" yaml:"sync_writes"`
}

// LoggingConfig configures diagnostic output.
type LoggingConfig struct {
	// Level is "debug", "info", "warn", or "error".
	Level string `json:"level" yaml:"level"`

	// Format is "json" or "text".
	Format string `json:"format" yaml:"format"`

	// Output is "stdout", "stderr", or a file path.
	Output string `json:"output" yaml:"output"`

	// AddSource includes file and line in log records.
	AddSource bool `json:"add_source" yaml:"add_source"`
}

// Loader reads and validates configuration.
type Loader interface {
	// Load builds the effective configuration from all layers.
	Load(ctx context.Context, path string) (*Config, error)

	// Validate checks a configuration for correctness and internal consistency.
	Validate(c *Config) []Issue
}

// Issue is a configuration problem.
type Issue struct {
	// Field is the dotted path to the offending setting.
	Field string `json:"field"`

	// Message explains the problem.
	Message string `json:"message"`

	// Fatal reports whether this prevents startup. Non-fatal issues are
	// warnings: a permissive-but-valid setting should be surfaced loudly
	// without refusing to start.
	Fatal bool `json:"fatal"`
}

// TODO(config): implement layered loading with the restrict-only override rule
// for security-relevant fields.
// TODO(config): enumerate which fields are security-relevant and therefore
// restrict-only. That list is itself a security control and belongs in devdocs/,
// not only in code.
