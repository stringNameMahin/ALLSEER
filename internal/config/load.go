package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/stringNameMahin/ALLSEER/internal/logging"
	"github.com/stringNameMahin/ALLSEER/internal/policy"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry"
)

// Defaults returns the configuration a daemon runs with when nothing is
// configured. Every security-relevant value is the safe one: interactive mode,
// approval required, fail closed on telemetry loss.
func Defaults() *Config {
	return &Config{
		Daemon: DaemonConfig{
			SocketPath: "/run/allseer/allseerd.sock",
			// Authorization is by SO_PEERCRED per request, not by file mode, so
			// any local user may connect and govern their own processes.
			SocketMode:            0o666,
			MaxConcurrentSessions: 8,
			MaxSessionsPerUser:    4,
			UnstartedSessionTTL:   10 * time.Minute,
		},
		Telemetry: telemetry.Config{
			ObjectPath:       "/usr/lib/allseer/allseer.bpf.o",
			RingBufferSize:   telemetry.DefaultRingBufferSize,
			EventChannelSize: 65536,
			FailClosedOnDrop: true,
		},
		Intent: IntentConfig{
			Analyzer:        "rules",
			EnableSanitizer: true,
		},
		Envelope: EnvelopeConfig{
			RequireApproval: true,
			ProfileDir:      "/etc/allseer/profiles",
			DefaultTTL:      time.Hour,
			InteractiveTTL:  12 * time.Hour,
			MaxGrants:       64,
		},
		Risk: RiskConfig{
			SensitivityPath: "/etc/allseer/sensitivity.yaml",
		},
		Policy: PolicyConfig{
			RuleSetPath:           "/etc/allseer/rules.yaml",
			DefaultMode:           policy.ModeInteractive,
			ApprovalTimeout:       5 * time.Minute,
			ApprovalTimeoutAction: "deny",
		},
		Audit: AuditConfig{
			Path:            "/var/lib/allseer/audit.jsonl",
			Format:          "jsonl",
			RecordAllEvents: true,
			SyncWrites:      false,
			MaxSizeMB:       100,
			MaxFiles:        10,
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "text",
			Output: "stderr",
		},
	}
}

// FileLoader loads YAML configuration over the defaults.
type FileLoader struct{}

var _ Loader = FileLoader{}

// Load reads path over Defaults. An empty path returns the defaults. Unknown
// keys are refused, so a misspelled security setting cannot silently fall back
// to a default.
func (FileLoader) Load(_ context.Context, path string) (*Config, error) {
	c := Defaults()
	if path == "" {
		return c, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("config: %s: %w", path, err)
	}
	return c, nil
}

// Validate reports problems with c. Fatal issues must refuse startup.
func (FileLoader) Validate(c *Config) []Issue { return Validate(c) }

// Validate reports problems with c.
func Validate(c *Config) []Issue {
	var out []Issue
	fatal := func(field, format string, a ...any) {
		out = append(out, Issue{Field: field, Message: fmt.Sprintf(format, a...), Fatal: true})
	}
	warn := func(field, format string, a ...any) {
		out = append(out, Issue{Field: field, Message: fmt.Sprintf(format, a...)})
	}

	if !filepath.IsAbs(c.Daemon.SocketPath) {
		fatal("daemon.socket_path", "must be absolute, got %q", c.Daemon.SocketPath)
	}
	if c.Daemon.SocketMode > 0o777 {
		fatal("daemon.socket_mode", "%o is not a permission mode", c.Daemon.SocketMode)
	}
	if c.Daemon.MaxConcurrentSessions <= 0 {
		fatal("daemon.max_concurrent_sessions", "must be positive")
	}
	if c.Daemon.MaxSessionsPerUser <= 0 {
		fatal("daemon.max_sessions_per_user", "must be positive")
	}
	if c.Daemon.UnstartedSessionTTL <= 0 {
		fatal("daemon.unstarted_session_ttl", "must be positive")
	}
	if c.Envelope.DefaultTTL <= 0 {
		fatal("envelope.default_ttl", "must be positive")
	}
	if c.Envelope.InteractiveTTL <= 0 {
		fatal("envelope.interactive_ttl", "must be positive")
	}
	if c.Telemetry.ObjectPath == "" {
		fatal("telemetry.object_path", "is required")
	}
	if err := telemetry.CheckRingBufferSize(c.Telemetry.RingBufferSize); err != nil {
		fatal("telemetry.ring_buffer_size", "%v", err)
	}
	if err := telemetry.CheckProbeNames(c.Telemetry.EnabledProbes); err != nil {
		fatal("telemetry.enabled_probes", "%v", err)
	}
	if c.Telemetry.EventChannelSize <= 0 {
		fatal("telemetry.event_channel_size", "must be positive")
	}
	if c.Envelope.MaxGrants <= 0 {
		fatal("envelope.max_grants", "must be positive")
	}
	if c.Audit.Format != "jsonl" {
		fatal("audit.format", "only \"jsonl\" is built, got %q", c.Audit.Format)
	}
	if !ValidMode(c.Policy.DefaultMode) {
		fatal("policy.default_mode", "unknown mode %q", c.Policy.DefaultMode)
	}
	if c.Policy.RuleSetPath == "" {
		fatal("policy.rule_set_path", "is required")
	}
	if c.Policy.ApprovalTimeoutAction != "deny" {
		fatal("policy.approval_timeout_action", "must be deny, got %q: a request nobody answers is never approved",
			c.Policy.ApprovalTimeoutAction)
	}
	if c.Policy.ApprovalTimeout <= 0 {
		fatal("policy.approval_timeout", "must be positive")
	}
	if c.Audit.Path == "" {
		fatal("audit.path", "is required: a daemon must not govern without an audit trail")
	}
	if c.Audit.MaxSizeMB < 0 || c.Audit.MaxFiles < 0 {
		fatal("audit.max_size_mb", "max_size_mb and max_files must not be negative")
	}
	if c.Audit.MaxSizeMB == 0 {
		warn("audit.max_size_mb", "0: the audit log is never rotated and grows without bound")
	}
	if _, err := logging.ParseLevel(c.Logging.Level); err != nil {
		fatal("logging.level", "%v", err)
	}
	if err := logging.CheckFormat(c.Logging.Format); err != nil {
		fatal("logging.format", "%v", err)
	}
	if err := logging.CheckOutput(c.Logging.Output); err != nil {
		fatal("logging.output", "%v", err)
	}
	if !c.Telemetry.FailClosedOnDrop {
		warn("telemetry.fail_closed_on_drop", "disabled: sessions continue across telemetry gaps")
	}
	if !c.Envelope.RequireApproval {
		warn("envelope.require_approval", "disabled: envelopes are sealed without a human reading them")
	}
	out = append(out, unimplemented(c)...)
	return out
}

// unimplemented reports settings this build accepts and does not act on.
//
// A configuration field that parses and then does nothing is worse than a
// missing one. The operator who writes drop_privileges: true has every reason
// to believe the daemon drops privileges, and nothing in the log or the status
// output would tell them otherwise. Each of these is reported with what the
// build actually does instead, so the gap is visible at startup rather than
// after an incident.
//
// Security-relevant settings are fatal when they are switched on: silently
// running with less protection than the file asks for is the failure this
// function exists to prevent. The rest warn, because the daemon's behaviour is
// still correct, just not configurable yet.
func unimplemented(c *Config) []Issue {
	var out []Issue
	ignored := func(field, what string) {
		out = append(out, Issue{Field: field, Message: "not implemented in this build: " + what})
	}
	refuse := func(field, what string) {
		out = append(out, Issue{Field: field, Message: "not implemented in this build: " + what, Fatal: true})
	}

	if c.Daemon.DropPrivileges {
		refuse("daemon.drop_privileges",
			"the daemon stays root for its lifetime; unset this or do not rely on it")
	}
	if c.Daemon.RunAsUser != "" {
		refuse("daemon.run_as_user", "privilege dropping is not implemented, so this user is never switched to")
	}
	if c.Telemetry.EnableDNSCorrelation {
		ignored("telemetry.enable_dns_correlation",
			"no DNS correlator exists, so hostname grants cannot match and connections reach policy by address")
	}
	if c.Telemetry.EnableBinaryHashing {
		ignored("telemetry.enable_binary_hashing", "executables are not hashed")
	}
	if c.Audit.RetentionDays > 0 {
		ignored("audit.retention_days", "rotated audit files are kept by count (max_files), not by age")
	}
	if c.Intent.Analyzer != "rules" {
		refuse("intent.analyzer", fmt.Sprintf("only \"rules\" is built, got %q", c.Intent.Analyzer))
	}
	return out
}

// Fatal returns the fatal subset of issues.
func Fatal(issues []Issue) []Issue {
	var out []Issue
	for _, i := range issues {
		if i.Fatal {
			out = append(out, i)
		}
	}
	return out
}

// ModeRank orders enforcement modes from least to most restrictive.
func ModeRank(m policy.Mode) int {
	switch m {
	case policy.ModeMonitor:
		return 0
	case policy.ModeWarn:
		return 1
	case policy.ModeInteractive:
		return 2
	case policy.ModeEnforce:
		return 3
	}
	return -1
}

// ValidMode reports whether m is a known mode.
func ValidMode(m policy.Mode) bool { return ModeRank(m) >= 0 }

// Restrict returns the stricter of the configured and requested modes. A
// request can tighten governance but never loosen it.
func Restrict(configured, requested policy.Mode) policy.Mode {
	if ModeRank(requested) > ModeRank(configured) {
		return requested
	}
	return configured
}
