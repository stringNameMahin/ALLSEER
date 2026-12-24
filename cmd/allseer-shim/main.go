// Command allseer-shim runs an agent under ALLSEER governance.
//
//	allseer-shim -- claude
//	allseer-shim --prompt "run the tests" -- claude -p "run the tests"
//
// Launch order is the security property: the shim starts a held copy of
// itself, the daemon moves that process into the session's cgroup and attaches
// telemetry, and only then is it released to exec the agent. The agent's first
// instruction runs observed. If the daemon cannot be reached, the agent is not
// launched at all.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/envelope"
	"github.com/stringNameMahin/ALLSEER/internal/intent"
	"github.com/stringNameMahin/ALLSEER/internal/ipc"
	"github.com/stringNameMahin/ALLSEER/internal/policy"
	"github.com/stringNameMahin/ALLSEER/internal/session"
	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
)

// Exit codes the shim itself produces. Anything else is the agent's.
const (
	exitNotLaunched = 125
	exitHoldFailed  = 126
	holdArg         = "__allseer_hold"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == holdArg {
		os.Exit(hold(os.Args[2:]))
	}
	os.Exit(run(os.Args[1:]))
}

// hold is the launcher half: it waits for the release byte on fd 3 and then
// becomes the agent. Without the byte it exits without running anything.
func hold(args []string) int {
	if len(args) < 2 || args[0] != "--" {
		return exitHoldFailed
	}
	gate := os.NewFile(3, "gate")
	var b [1]byte
	n, _ := gate.Read(b[:])
	_ = gate.Close()
	if n != 1 || b[0] != 'g' {
		return exitHoldFailed
	}
	path, argv := args[1], args[2:]
	err := syscall.Exec(path, argv, os.Environ())
	fmt.Fprintf(os.Stderr, "allseer-shim: exec %s: %v\n", path, err)
	return exitHoldFailed
}

func run(args []string) int {
	fs := flag.NewFlagSet("allseer-shim", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "Usage: allseer-shim [flags] -- <agent> [args...]\n\nRun an agent under ALLSEER governance.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	var (
		socket     = fs.String("socket", envOr("ALLSEER_SOCKET", "/run/allseer/allseerd.sock"), "Daemon socket")
		prompt     = fs.String("prompt", "", "The task the agent is given, when there is just one (adds what the task needs to the envelope)")
		promptFile = fs.String("prompt-file", "", "Read the prompt from a file")
		profile    = fs.String("agent", "", "Agent profile to use, or none (default: chosen by the agent's command name)")
		workspace  = fs.String("workspace", "", "Workspace root (default: current directory)")
		mode       = fs.String("mode", "", "Request a stricter enforcement mode (monitor, warn, interactive, enforce)")
		yes        = fs.Bool("yes", false, "Approve the envelope without asking (it is still printed)")
		noTTY      = fs.Bool("no-tty-approvals", false, "Do not prompt on the terminal for runtime approvals; use allseerctl approve")
		quiet      = fs.Bool("quiet", false, "Print less")
		without    = fs.String("without-env", "", "Environment variables to keep from the agent, separated by commas")
	)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	agent := fs.Args()
	if len(agent) == 0 {
		fs.Usage()
		return 2
	}
	text := *prompt
	if *promptFile != "" {
		b, err := os.ReadFile(*promptFile)
		if err != nil {
			return fail("reading the prompt: %v", err)
		}
		if text = string(b); strings.TrimSpace(text) == "" {
			return fail("the prompt file %s is empty", *promptFile)
		}
	}
	ws := *workspace
	if ws == "" {
		ws, _ = os.Getwd()
	}
	ws, _ = filepath.Abs(ws)

	agentPath, err := exec.LookPath(agent[0])
	if err != nil {
		return fail("agent %q: %v", agent[0], err)
	}
	agentPath, _ = filepath.Abs(agentPath)

	// A signal before the agent is released cancels the launch, and the
	// session with it. Without this, Ctrl-C at the approval prompt would kill
	// the shim and leave the session holding a slot.
	ctx, interrupt := context.WithCancel(context.Background())
	defer interrupt()
	sig := newInterrupts(interrupt)
	defer sig.stop()

	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	client, err := ipc.Dial(dialCtx, *socket)
	cancel()
	if code, ok := sig.aborted(); ok {
		return code
	}
	if err != nil {
		return fail("the governance daemon is not reachable (%v); refusing to launch the agent ungoverned", err)
	}

	resp, err := client.CreateSession(ctx, ipc.CreateSessionRequest{
		Prompt: text, WorkspaceRoot: ws, Mode: policy.Mode(*mode),
		AgentIdentity: filepath.Base(agentPath), Profile: *profile, Workspace: gatherWorkspace(ws),
	})
	if code, ok := sig.aborted(); ok {
		// A session the daemon made before the reply was lost expires on its
		// own; its id never reached us.
		return code
	}
	if err != nil {
		return fail("creating the session: %v", err)
	}
	sid := resp.SessionID
	abandon := func(why string) { cancelSession(client, sid, why) }
	environ := withoutNames(os.Environ(), strings.Split(*without, ","))
	extra := missingFrom(environ, resp.Environment)
	printEnvelope(os.Stderr, resp, extra, *quiet)
	if names := credentials(environ); len(names) > 0 {
		note("the agent gets these from your shell, and they look like credentials: %s", strings.Join(names, ", "))
		note("  it can use them and pass them on; keep one from it with: --without-env NAME")
	}

	if resp.RequiresApproval {
		ok, method := *yes, ipc.ApprovedByFlag
		if *yes {
			note("envelope approved by --yes")
		} else {
			method = ipc.ApprovedOnTerminal
			ok, err = askTTY(ctx, "Approve this envelope and launch the agent? [y/N] ", false)
			if code, interrupted := sig.aborted(); interrupted {
				abandon("interrupted at the approval prompt")
				return code
			}
			if err != nil {
				abandon("no terminal to approve on")
				return fail("approval needs a terminal or --yes: %v", err)
			}
		}
		if err := client.ApproveEnvelope(ctx, ipc.ApproveEnvelopeRequest{SessionID: sid, Approved: ok, Method: method}); err != nil {
			abandon("recording the approval failed")
			if code, interrupted := sig.aborted(); interrupted {
				return code
			}
			return fail("recording approval: %v", err)
		}
		if !ok {
			note("envelope rejected; the agent was not launched")
			return exitNotLaunched
		}
	}
	if code, ok := sig.aborted(); ok {
		abandon("interrupted before the agent started")
		return code
	}

	self, err := os.Executable()
	if err != nil {
		abandon("the shim could not locate itself")
		return fail("locating the shim binary: %v", err)
	}
	gateR, gateW, err := os.Pipe()
	if err != nil {
		abandon("the shim could not create its launch pipe")
		return fail("%v", err)
	}
	child := exec.Command(self, append([]string{holdArg, "--", agentPath}, agent...)...)
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	child.Env = append(environ, extra...)
	child.ExtraFiles = []*os.File{gateR}
	if err := child.Start(); err != nil {
		_ = gateW.Close()
		abandon("the agent launcher did not start")
		return fail("starting the agent launcher: %v", err)
	}
	_ = gateR.Close()
	// stopChild ends the held launcher. It has run no agent code: without
	// the release byte it exits on its own.
	stopChild := func() {
		_ = gateW.Close()
		_ = child.Process.Kill()
		_ = child.Wait()
	}

	if err := client.StartSession(ctx, sid, int32(child.Process.Pid)); err != nil {
		stopChild()
		abandon("the session could not be started")
		if code, ok := sig.aborted(); ok {
			return code
		}
		return fail("the daemon could not govern the agent (%v); it was not launched", err)
	}
	// From here on signals go to the agent. A signal that arrived first
	// still cancels the launch.
	if code, ok := sig.release(child.Process); ok {
		stopChild()
		abandon("interrupted before the agent started")
		return code
	}

	approvalsCtx, stopApprovals := context.WithCancel(ctx)
	var lost atomic.Pointer[string]
	go watchApprovals(approvalsCtx, client, sid, !*noTTY)
	go watchDaemon(approvalsCtx, client, sid, func(why string) {
		lost.Store(&why)
		_ = child.Process.Kill()
	})

	if _, err := gateW.Write([]byte{'g'}); err != nil {
		stopApprovals()
		stopChild()
		abandon("the agent could not be released")
		return fail("releasing the agent: %v", err)
	}
	_ = gateW.Close()

	code := exitCode(child.Wait())
	stopApprovals()
	sig.stop()

	// Nothing to report the end to, and the agent was stopped because of it.
	if why := lost.Load(); why != nil {
		note("the session was not ended cleanly: %s", *why)
		return code
	}
	endCtx, cancelEnd := context.WithTimeout(ctx, 30*time.Second)
	s, err := client.EndSession(endCtx, sid, code)
	cancelEnd()
	if err != nil {
		note("ending the session: %v", err)
		return code
	}
	printOutcome(s)
	return code
}

// interrupts tracks the shim's signals. Before release a signal cancels the
// launch; after it, the signal is passed on to the agent. SIGINT is not
// passed on: the terminal already sent it to the agent's process group.
type interrupts struct {
	ch     chan os.Signal
	cancel context.CancelFunc

	mu       sync.Mutex
	released bool
	caught   os.Signal
	child    *os.Process
	stopped  bool
}

func newInterrupts(cancel context.CancelFunc) *interrupts {
	in := &interrupts{ch: make(chan os.Signal, 4), cancel: cancel}
	signal.Notify(in.ch, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	go in.loop()
	return in
}

func (in *interrupts) loop() {
	for s := range in.ch {
		in.mu.Lock()
		if in.released {
			p := in.child
			in.mu.Unlock()
			if s != syscall.SIGINT && p != nil {
				_ = p.Signal(s)
			}
			continue
		}
		if in.caught == nil {
			in.caught = s
		}
		in.mu.Unlock()
		in.cancel()
	}
}

// aborted reports whether a signal cancelled the launch, and the exit code
// to leave with.
func (in *interrupts) aborted() (int, bool) {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.code()
}

// release hands signals over to the agent's launcher. It reports a signal
// that arrived before it instead.
func (in *interrupts) release(p *os.Process) (int, bool) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if code, ok := in.code(); ok {
		return code, true
	}
	in.released, in.child = true, p
	return 0, false
}

// code is aborted without the lock. Caller holds mu.
func (in *interrupts) code() (int, bool) {
	if in.caught == nil {
		return 0, false
	}
	note("interrupted by %v; the agent was not launched", in.caught)
	if s, ok := in.caught.(syscall.Signal); ok {
		return 128 + int(s), true
	}
	return exitNotLaunched, true
}

func (in *interrupts) stop() {
	in.mu.Lock()
	defer in.mu.Unlock()
	if !in.stopped {
		in.stopped = true
		signal.Stop(in.ch)
		close(in.ch)
	}
}

// cancelSession ends a session whose agent will not run, so it does not hold
// a slot until it expires.
func cancelSession(c *ipc.SocketClient, sid, why string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.CancelSession(ctx, sid, why); err != nil {
		note("cancelling session %s: %v", sid, err)
	}
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return ee.ExitCode()
	}
	return exitNotLaunched
}

// watchApprovals tells the user why their agent stopped, and asks on the
// terminal when one is available.
func watchApprovals(ctx context.Context, c *ipc.SocketClient, sid string, useTTY bool) {
	ch, err := c.StreamApprovals(ctx)
	if err != nil {
		return
	}
	for req := range ch {
		if req.SessionID != sid {
			continue
		}
		fmt.Fprintf(os.Stderr, "\n[allseer] AGENT PAUSED, approval %s required\n[allseer] %s\n"+
			"[allseer] yes lets the agent go on; no, or no answer by %s, stops it and everything it started\n",
			req.ID, req.Summary, req.Deadline.Local().Format("15:04:05"))
		if !useTTY {
			fmt.Fprintf(os.Stderr, "[allseer] answer with: allseerctl approve %s   or   allseerctl deny %s\n", req.ID, req.ID)
			continue
		}
		ok, err := askWhilePending(ctx, c, req.ID)
		switch {
		case err == nil:
		case ctx.Err() != nil:
			return
		case errors.Is(err, context.Canceled):
			fmt.Fprintf(os.Stderr, "[allseer] approval %s was settled elsewhere\n", req.ID)
			redraw()
			continue
		default:
			fmt.Fprintf(os.Stderr, "[allseer] no terminal (%v); answer with allseerctl approve %s\n", err, req.ID)
			continue
		}
		// A denial ends the agent, and with it ctx, before the reply arrives.
		answerCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		err = c.RespondApproval(answerCtx, decision.ApprovalResponse{RequestID: req.ID, Approved: ok})
		cancel()
		if err != nil {
			fmt.Fprintf(os.Stderr, "[allseer] answering %s: %v\n", req.ID, err)
		} else if ok {
			redraw()
		}
	}
}

const approvalQuestion = "[allseer] let the agent go on? type yes or no: "

// askWhilePending asks on the terminal for as long as the request is open. An
// answer from allseerctl, the approval timeout or the end of the session
// closes it, and the question is withdrawn so the terminal goes back to the
// agent.
func askWhilePending(ctx context.Context, c *ipc.SocketClient, id string) (bool, error) {
	askCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-askCtx.Done():
				return
			case <-t.C:
			}
			pending, err := c.PendingApprovals(askCtx)
			if err != nil {
				continue
			}
			open := false
			for _, p := range pending {
				open = open || p.ID == id
			}
			if !open {
				cancel()
				return
			}
		}
	}()
	return askTTY(askCtx, approvalQuestion, true)
}

// watchDaemon stops the agent if the daemon stops answering, or answers without
// the session.
//
// The shim refuses to launch an agent with no daemon reachable. A daemon that
// disappears mid-session leaves the agent running with nothing observing it,
// which is the same situation, so it gets the same answer. The grace period is
// there so a slow reply does not kill a long build. A daemon restarted inside
// it comes back without the session, which lived in the old one's memory, and
// freezes the agent as a leftover: waiting on it would hang the terminal with
// nothing said.
//
// It kills the launcher it started. Descendants that have left that process
// behind are out of reach: killing the session cgroup needs the daemon, and
// the shim is unprivileged by design.
func watchDaemon(ctx context.Context, c *ipc.SocketClient, sid string, kill func(why string)) {
	const (
		every = 2 * time.Second
		grace = 10 * time.Second
	)
	t := time.NewTicker(every)
	defer t.Stop()
	var downSince time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, err := c.GetSession(callCtx, sid)
		cancel()
		var pe *ipc.Error
		if errors.As(err, &pe) && pe.Code == ipc.ErrCodeSessionNotFound {
			fmt.Fprintf(os.Stderr, "\n[allseer] the governance daemon restarted and no longer knows session %s; "+
				"stopping the agent\n[allseer] processes it left are frozen; root can list them with: allseerctl leftovers\n", sid)
			kill("the governance daemon restarted without it")
			return
		}
		if governs(err) {
			downSince = time.Time{}
			continue
		}
		if downSince.IsZero() {
			downSince = time.Now()
			continue
		}
		if time.Since(downSince) < grace {
			continue
		}
		fmt.Fprintf(os.Stderr,
			"\n[allseer] the governance daemon has not answered for %s; stopping the agent (%v)\n", grace, err)
		kill("the governance daemon is gone")
		return
	}
}

// governs reports whether an answer to GetSession came from a daemon that is
// there and working. An error from the daemon counts, except the one that says
// it has stopped judging events.
func governs(err error) bool {
	var pe *ipc.Error
	if err == nil {
		return true
	}
	return errors.As(err, &pe) && pe.Code != ipc.ErrCodeStalled
}

// modeMeaning says what to expect in each mode. No operation is held back
// while it is judged, so none of these may read as prevention.
var modeMeaning = map[policy.Mode]string{
	policy.ModeMonitor:     "everything is recorded and nothing is stopped",
	policy.ModeWarn:        "everything is recorded and nothing is stopped",
	policy.ModeInteractive: "after a risky operation the agent is paused and you are asked; after a forbidden one it is stopped",
	policy.ModeEnforce:     "after a risky or forbidden operation the agent is stopped, without asking",
}

func printEnvelope(w io.Writer, r *ipc.CreateSessionResponse, extra []string, quiet bool) {
	env := r.Envelope
	fmt.Fprintf(w, "[allseer] session %s\n", r.SessionID)
	if env.Intent.TaskType == intent.TaskTypeInteractive {
		fmt.Fprintf(w, "[allseer] %s\n", env.Intent.Summary)
	} else {
		fmt.Fprintf(w, "[allseer] task: %s (%s, confidence %.2f)\n", env.Intent.Summary, env.Intent.TaskType, env.Intent.Confidence)
	}
	if r.Agent != "" {
		fmt.Fprintf(w, "[allseer] agent: %s\n", r.Agent)
	}
	if len(extra) > 0 {
		fmt.Fprintf(w, "[allseer] %s\n[allseer]   set for the agent: %s\n", r.EnvironmentReason, strings.Join(extra, " "))
	}
	fmt.Fprintf(w, "[allseer] mode %s: %s\n", r.Mode, modeMeaning[r.Mode])
	fmt.Fprintf(w, "[allseer] this approval lasts until %s\n", env.ExpiresAt.Local().Format("Mon 15:04"))
	for _, a := range env.Intent.Ambiguities {
		fmt.Fprintf(w, "[allseer]   ambiguity: %s\n", a)
	}
	if !quiet {
		fmt.Fprintf(w, "[allseer] expected capabilities (workspace %s):\n", env.Constraints.WorkspaceRoot)
		for _, g := range env.Grants {
			fmt.Fprintf(w, "[allseer]   + %-13s %s\n[allseer]       %s\n", g.Kind, g.Rationale, selector(g))
		}
		for _, g := range env.Denials {
			fmt.Fprintf(w, "[allseer]   - %-13s %s\n[allseer]       %s\n", g.Kind, g.Rationale, selector(g))
		}
	}
	for _, warn := range r.Warnings {
		fmt.Fprintf(w, "[allseer] WARNING: %s\n", warn)
	}
	fmt.Fprintf(w, "[allseer] digest %s\n", env.Digest)
}

func selector(g capability.Grant) string { return envelope.DescribeSelector(g.Selector) }

func printOutcome(s *session.Session) {
	w := os.Stderr
	o, sum := s.Outcome, s.Summary
	fmt.Fprintf(w, "[allseer] session %s %s: %s\n", s.ID, s.State, o.Reason)
	fmt.Fprintf(w, "[allseer]   %d events, %d decisions, %d violations, %d blocked, peak risk %.0f\n",
		sum.EventsObserved, sum.DecisionsIssued, o.ViolationCount, o.BlockedCount, sum.PeakRiskScore)
	if !o.TelemetryComplete {
		fmt.Fprintln(w, "[allseer]   TELEMETRY INCOMPLETE: conclusions about this session are unsound")
	}
	for _, v := range sum.TopViolations {
		fmt.Fprintf(w, "[allseer]   violation: %s\n", v)
	}
	// Allowed in every mode, enforce included: the rules stop an unmatched
	// connection only once its risk is high enough.
	if sum.UnmatchedConnects > 0 {
		fmt.Fprintf(w, "[allseer]   %d connections were allowed although no grant matched them\n", sum.UnmatchedConnects)
		for _, c := range sum.UnmatchedConnectTargets {
			fmt.Fprintf(w, "[allseer]   allowed, unmatched: %s (%s) x%d\n", c.Target, c.Verdict, c.Count)
		}
	}
}

func note(format string, a ...any) { fmt.Fprintf(os.Stderr, "[allseer] "+format+"\n", a...) }

func fail(format string, a ...any) int {
	fmt.Fprintf(os.Stderr, "allseer-shim: "+format+"\n", a...)
	return exitNotLaunched
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
