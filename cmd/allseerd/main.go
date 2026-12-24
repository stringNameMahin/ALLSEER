// Command allseerd is the ALLSEER governance daemon.
//
// It loads the BPF object, refuses to start if the attribution floor does not
// attach, and serves the control socket that allseer-shim and allseerctl use.
// It must run as root: loading probes, writing the filter map and managing
// session cgroups all need it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/adapter"
	"github.com/stringNameMahin/ALLSEER/internal/audit"
	"github.com/stringNameMahin/ALLSEER/internal/buildinfo"
	"github.com/stringNameMahin/ALLSEER/internal/config"
	"github.com/stringNameMahin/ALLSEER/internal/containment"
	"github.com/stringNameMahin/ALLSEER/internal/daemon"
	"github.com/stringNameMahin/ALLSEER/internal/ipc"
	"github.com/stringNameMahin/ALLSEER/internal/logging"
	"github.com/stringNameMahin/ALLSEER/internal/policy"
	"github.com/stringNameMahin/ALLSEER/internal/risk"
	"github.com/stringNameMahin/ALLSEER/internal/sdnotify"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry"
	"github.com/stringNameMahin/ALLSEER/internal/trust"
)

// report logs configuration issues at the severity they carry.
func report(log *slog.Logger, issues []config.Issue) {
	for _, i := range issues {
		if i.Fatal {
			log.Error("configuration", "field", i.Field, "problem", i.Message)
		} else {
			log.Warn("configuration", "field", i.Field, "problem", i.Message)
		}
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == selfTestArg {
		os.Exit(selfTestChild(os.Args[2:]))
	}
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("allseerd", flag.ContinueOnError)
	var (
		cfgPath     = fs.String("config", "", "YAML configuration file (defaults apply when empty)")
		socket      = fs.String("socket", "", "Override daemon.socket_path")
		object      = fs.String("object", "", "Override telemetry.object_path")
		rules       = fs.String("rules", "", "Override policy.rule_set_path")
		sensitivity = fs.String("sensitivity", "", "Override risk.sensitivity_path")
		profiles    = fs.String("profiles", "", "Override envelope.profile_dir")
		auditPath   = fs.String("audit", "", "Override audit.path")
		mode        = fs.String("mode", "", "Override policy.default_mode")
		cgroupBase  = fs.String("cgroup-base", "", "Directory session cgroups are created in")
		check       = fs.Bool("check", false, "Validate configuration and exit")
		untrusted   = fs.Bool("allow-untrusted-files", false, "Development only: run with rules, configuration or a BPF object that others can change")
		freeze      = fs.Bool("freeze-leftovers", false, "Freeze the agents a dead daemon left running, and exit")
		version     = fs.Bool("version", false, "Print version and exit")
	)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *version {
		fmt.Println(buildinfo.String())
		return 0
	}
	// Redacted from the first line, before the configuration that chooses
	// where diagnostics go has been read.
	log := slog.New(logging.NewRedactingHandler(
		slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}), logging.DefaultRedactor()))

	// Before the configuration: whatever stopped the daemon may be a file it
	// can no longer read.
	if *freeze {
		return freezeLeftovers(log, *cgroupBase)
	}

	cfg, err := config.FileLoader{}.Load(context.Background(), *cfgPath)
	if err != nil {
		log.Error("loading configuration", "err", err)
		return 1
	}
	override(&cfg.Daemon.SocketPath, *socket)
	override(&cfg.Telemetry.ObjectPath, *object)
	override(&cfg.Policy.RuleSetPath, *rules)
	override(&cfg.Risk.SensitivityPath, *sensitivity)
	override(&cfg.Envelope.ProfileDir, *profiles)
	override(&cfg.Audit.Path, *auditPath)
	if *mode != "" {
		cfg.Policy.DefaultMode = policy.Mode(*mode)
	}
	issues := append(config.Validate(cfg), untrustedFiles(cfg, *cfgPath, *untrusted)...)
	if fatal := len(config.Fatal(issues)) > 0; fatal || *check {
		report(log, issues)
		if fatal {
			return 1
		}
		if _, err := loadGoverning(context.Background(), log, cfg); err != nil {
			log.Error("refusing to govern", "err", err)
			return 1
		}
		fmt.Println("configuration, rules, sensitivity list and agent profiles OK")
		return 0
	}
	configured, closeLog, err := logging.New(logging.Options{
		Level: cfg.Logging.Level, Format: cfg.Logging.Format,
		Output: cfg.Logging.Output, AddSource: cfg.Logging.AddSource,
	}, os.Stdout, os.Stderr)
	if err != nil {
		log.Error("opening the diagnostic log", "err", err)
		return 1
	}
	defer func() { _ = closeLog.Close() }()
	log = configured
	report(log, issues)

	// Judging a busy agent makes a lot of short-lived garbage. Collecting it
	// less often keeps up with a build; the limit is half of what the service
	// may use, and the collector works harder as it comes near.
	debug.SetGCPercent(400)
	debug.SetMemoryLimit(1 << 30)

	if err := preflight(cfg); err != nil {
		log.Error("preflight failed; refusing to govern", "err", err)
		return 1
	}

	// SIGHUP shuts down rather than reloading: this build refuses policy
	// reload outright, and the default action for an unhandled SIGHUP kills
	// the daemon without ending its sessions, which leaves governed agents
	// running unobserved.
	ctx, stop := signal.NotifyContext(context.Background(),
		syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	mgr, err := containment.NewManager(*cgroupBase)
	if err != nil {
		log.Error("session cgroups", "err", err)
		return 1
	}
	caps := mgr.Capabilities()
	if !caps.Freeze {
		log.Error("cgroup.freeze is unavailable; sessions could not be contained")
		return 1
	}
	// One daemon per base. Without this a second daemon would freeze or kill
	// the first one's live sessions as leftovers.
	if err := mgr.Lock(); err != nil {
		log.Error("refusing to start", "base", mgr.Base(), "err", err)
		return 1
	}
	defer func() { _ = mgr.Unlock() }()

	// Before anything else that can refuse to start, so a daemon that cannot
	// come back still stops the agents its predecessor left running.
	leftovers := sweep(ctx, log, mgr)

	gov, err := loadGoverning(ctx, log, cfg)
	if err != nil {
		log.Error("refusing to govern", "err", err)
		return 1
	}
	// After the lock: a daemon refused for the base must not create or touch
	// the audit log of the one that holds it.
	sink, err := audit.Open(cfg.Audit)
	if err != nil {
		log.Error("opening audit log", "err", err)
		return 1
	}
	defer sink.Close()
	sink.OnRotationError(func(err error) {
		log.Error("audit log rotation failed; records continue in the current file, which keeps growing",
			"path", cfg.Audit.Path, "err", err)
	})
	// Not the signal's context: a shutdown still reads the last events of the
	// sessions it ends, and Close stops the stream after that.
	tel, err := newTelemetry(context.WithoutCancel(ctx), cfg.Telemetry)
	if err != nil {
		log.Error("telemetry failed to start; refusing to govern", "err", err)
		return 1
	}
	defer tel.Close()
	reportCoverage(log, tel.Coverage())
	unwatched := policy.Unwatched(gov.rules, tel.Coverage().Observable)
	if len(unwatched) > 0 {
		log.Warn("some rules never apply: no probe reports the operations they are about", "rules", unwatched)
	}

	d, err := daemon.New(daemon.Options{
		Config:    cfg,
		Telemetry: tel,
		Groups:    daemon.CgroupGroups{M: mgr},
		Host:      daemon.ProcHost{},
		Policy:    gov.policy,

		PolicyVersion:  gov.rules.Identity(),
		UnwatchedRules: unwatched,
		Risk:           gov.risk,
		Audit:          sink,
		Resolvers:      daemon.Resolvers("/etc/resolv.conf"),
		Agents:         gov.agents,
		Logger:         log,
		Version:        buildinfo.String(),
		Prober:         selfTestProber,
		Leftovers:      leftovers,
		Alive:          func() { notify(log, sdnotify.Alive) },
	})
	if err != nil {
		log.Error("building daemon", "err", err)
		return 1
	}

	// Before the control socket exists, so no session can be created on
	// telemetry that has not been shown to report. SelfTest logs the detail.
	if _, err := d.SelfTest(ctx); err != nil {
		return 1
	}

	srv := &ipc.SocketServer{Path: cfg.Daemon.SocketPath, Mode: os.FileMode(cfg.Daemon.SocketMode), Handler: d, Logger: log}
	if err := srv.Listen(); err != nil {
		log.Error("control socket", "err", err)
		return 1
	}
	go func() {
		if err := srv.Serve(ctx); err != nil {
			log.Error("control socket stopped", "err", err)
		}
	}()
	for _, s := range policy.Weakened(ctx, gov.policy, cfg.Policy.DefaultMode) {
		log.Error("reduced protection: the loaded rules do not provide a safeguard", "rules", cfg.Policy.RuleSetPath, "missing", s)
	}
	log.Info("allseerd ready", "rules", gov.rules.Identity(), "socket", cfg.Daemon.SocketPath, "mode", cfg.Policy.DefaultMode,
		"audit", cfg.Audit.Path, "enforcer", daemon.MechanismCgroup, "cgroups", mgr.Base())

	notify(log, sdnotify.Ready)
	runErr := d.Run(ctx)
	notify(log, sdnotify.Stopping)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	d.Shutdown(shutdownCtx)
	if runErr != nil {
		log.Error("governance stopped", "err", runErr)
		return 1
	}
	log.Info("allseerd stopped")
	return 0
}

func notify(log *slog.Logger, state string) {
	if err := sdnotify.Send(state); err != nil {
		log.Error("reporting to the service manager", "state", state, "err", err)
	}
}

// freezeLeftovers freezes every session cgroup that still holds processes. The
// service runs it when the daemon is gone, however it went, so a crash, a hang
// or a daemon that cannot restart stops the agents instead of leaving them
// running unobserved. It needs no configuration, no rules and no probes.
func freezeLeftovers(log *slog.Logger, base string) int {
	mgr, err := containment.NewManager(base)
	if err != nil {
		log.Error("session cgroups", "err", err)
		return 1
	}
	if err := mgr.Lock(); err != nil {
		if errors.Is(err, containment.ErrBaseInUse) {
			log.Info("a daemon is running; its sessions were left alone", "base", mgr.Base())
			return 0
		}
		log.Error("refusing to act on session cgroups", "base", mgr.Base(), "err", err)
		return 1
	}
	defer func() { _ = mgr.Unlock() }()
	res := sweep(context.Background(), log, mgr)
	if len(res.Frozen) < len(res.Populated) {
		return 1
	}
	return 0
}

// untrustedFiles names every file the daemon acts on that somebody other than
// root can change. Nothing is checked for another user, who can only be
// validating a configuration.
func untrustedFiles(cfg *config.Config, cfgPath string, allow bool) []config.Issue {
	if os.Geteuid() != 0 {
		return nil
	}
	var out []config.Issue
	type file struct{ field, path string }
	files := []file{
		{"--config", cfgPath},
		{"telemetry.object_path", cfg.Telemetry.ObjectPath},
		{"policy.rule_set_path", cfg.Policy.RuleSetPath},
		{"risk.sensitivity_path", cfg.Risk.SensitivityPath},
		{"envelope.profile_dir", cfg.Envelope.ProfileDir},
		{"audit.path", cfg.Audit.Path},
	}
	// A directory that is not there, or cannot be read, is reported on loading.
	named, _ := adapter.Files(cfg.Envelope.ProfileDir)
	for _, p := range named {
		files = append(files, file{"envelope.profile_dir", p})
	}
	for _, f := range files {
		if f.path == "" {
			continue
		}
		if err := trust.Check(f.path); errors.Is(err, trust.ErrUntrusted) {
			out = append(out, config.Issue{Field: f.field, Fatal: !allow,
				Message: err.Error() + "; an agent running as that user could switch governance off"})
		}
	}
	return out
}

// governing is what the daemon judges agents by.
type governing struct {
	rules  *policy.RuleSet
	policy *policy.RuleEngine
	risk   *risk.BaselineEngine
	agents *adapter.Set
}

// loadGoverning reads the files the configuration names. --check runs it too,
// so a file that passes there also starts.
func loadGoverning(ctx context.Context, log *slog.Logger, cfg *config.Config) (*governing, error) {
	var g governing
	var err error
	if g.rules, err = policy.NewLoader().Load(ctx, cfg.Policy.RuleSetPath); err != nil {
		return nil, err
	}
	for _, i := range policy.LintRuleSet(g.rules) {
		log.Warn("rules", "rule", i.RuleID, "problem", i.Message)
	}
	if g.policy, err = policy.NewEngine(g.rules); err != nil {
		return nil, err
	}
	oracle, err := risk.LoadResourceOracle(cfg.Risk.SensitivityPath)
	if err != nil {
		return nil, fmt.Errorf("sensitivity list: %w", err)
	}
	if g.risk, err = risk.NewEngineWithOracle(oracle); err != nil {
		return nil, err
	}
	if g.agents, err = loadProfiles(log, cfg.Envelope.ProfileDir); err != nil {
		return nil, fmt.Errorf("agent profiles: %w", err)
	}
	return &g, nil
}

// loadProfiles reads the agent profiles. A directory that is not there means no
// agent is known, which is safe and tiresome; a file that is wrong is refused.
func loadProfiles(log *slog.Logger, dir string) (*adapter.Set, error) {
	if dir == "" {
		return nil, nil
	}
	set, err := adapter.Load(dir)
	if errors.Is(err, fs.ErrNotExist) {
		log.Warn("no agent profiles; every agent is asked about its own settings and connections", "dir", dir)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	log.Info("agent profiles loaded", "dir", dir, "agents", set.Names())
	return set, nil
}

func override(dst *string, v string) {
	if v != "" {
		*dst = v
	}
}

// preflight fails with an actionable message rather than with an errno from
// deep inside libbpf.
func preflight(cfg *config.Config) error {
	var problems []string
	if os.Geteuid() != 0 {
		problems = append(problems, "must run as root (loading BPF and managing cgroups need CAP_BPF and CAP_SYS_ADMIN)")
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		problems = append(problems, "kernel BTF is missing at /sys/kernel/btf/vmlinux (CO-RE needs CONFIG_DEBUG_INFO_BTF)")
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		problems = append(problems, "no cgroup v2 unified hierarchy at /sys/fs/cgroup")
	}
	if _, err := os.Stat(cfg.Telemetry.ObjectPath); err != nil {
		problems = append(problems, fmt.Sprintf("BPF object %s: %v (build it with make bpf)", cfg.Telemetry.ObjectPath, err))
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// sweep clears the empty session cgroups a previous daemon left behind and
// freezes the ones that still hold processes, so nothing runs ungoverned
// while an operator decides. allseerctl leftovers lists them and can thaw or
// kill them.
func sweep(ctx context.Context, log *slog.Logger, mgr *containment.Manager) containment.SweepResult {
	res, err := mgr.Sweep(ctx)
	if err != nil {
		log.Error("sweeping leftover session cgroups", "base", mgr.Base(), "err", err)
		return res
	}
	if len(res.Removed) > 0 {
		log.Info("removed empty session cgroups left by an earlier daemon",
			"base", mgr.Base(), "removed", res.Removed)
	}
	frozen := make(map[string]bool, len(res.Frozen))
	for _, name := range res.Frozen {
		frozen[name] = true
	}
	for _, name := range res.Populated {
		if frozen[name] {
			log.Warn("froze a leftover session cgroup an earlier daemon left running; see allseerctl leftovers",
				"base", mgr.Base(), "session", name)
			continue
		}
		log.Error("a leftover session cgroup could not be frozen; nothing is governing its processes",
			"base", mgr.Base(), "session", name)
	}
	return res
}

func reportCoverage(log *slog.Logger, cov telemetry.Coverage) {
	attached := 0
	for _, p := range cov.Probes {
		if p.Attached {
			attached++
		} else {
			log.Error("probe not attached: blind spot", "probe", p.Name, "family", p.Family, "err", p.Error)
		}
	}
	log.Info("telemetry coverage", "probes_attached", attached, "observable", cov.Observable,
		"unobservable", cov.Unobservable, "unsupported", cov.Unsupported, "degraded", cov.Degraded)

	// An observable kind is not a fully watched one. Naming the entry points
	// nothing reports keeps "observable" from reading as "nothing gets past
	// this", which for network egress is the difference between watching
	// connect and watching every way out.
	for _, g := range cov.EntryPoints {
		if len(g.Missing) > 0 {
			log.Warn("capability is observed through some entry points but not all",
				"capability", g.Kind, "observed", g.Observed, "unwatched", g.Missing)
		}
		if len(g.SuccessOnly) > 0 {
			log.Warn("entry points recorded only when the kernel permits the operation",
				"capability", g.Kind, "success_only", g.SuccessOnly)
		}
	}
}
