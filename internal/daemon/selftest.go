package daemon

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/ipc"
	"github.com/stringNameMahin/ALLSEER/internal/telemetry"
	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/event"
)

// The startup self-test.
//
// Every probe in this object can be attached and still not report. On one
// kernel update the open probe's entry side stopped running while its exit
// side and every other probe kept going, so the daemon listed 29 probes
// attached, reported coverage as complete, and recorded nothing when an agent
// read /etc/shadow in enforce mode. Attachment is a statement about the kernel
// accepting a program; it says nothing about the program running.
//
// So before governing anything the daemon performs one open and waits for its
// record. The open is chosen so that only the critical probe can report it: a
// path that does not exist. A failed lookup never reaches security_file_open,
// so the kernel-side hook cannot satisfy this check, and the record has to come
// from the openat pair on do_sys_openat2 - the path that reports refused and
// failed opens, which is the one a credential denial depends on. The record
// must carry the probe's return value (ENOENT), not the hook's "outcome
// unobserved" marker and kernel path, or the check fails.
//
// The kernel-side open hook, the connect pair and the exec probe are proved
// the same way, each by an operation only it can report in full. The check is
// repeated while sessions run (health.go).
//
// The open runs in a dedicated cgroup, in a separate process the prober starts
// and holds until the cgroup is tracked, the same launch order the shim uses
// for an agent. Its records are consumed here and never reach a pipeline or the
// audit log.

// DefaultSelfTestTimeout bounds how long the self-test waits for its record.
// The record normally arrives in milliseconds; this is a deadline for a probe
// that is not going to report, not a performance target.
const DefaultSelfTestTimeout = 5 * time.Second

// SelfTestProbe names the probe family the self-test proves.
const SelfTestProbe = telemetry.FamilyOpenat

// ErrSelfTestFailed means the critical probe did not report the open the
// self-test performed. The daemon must not govern after it.
var ErrSelfTestFailed = errors.New("daemon: telemetry self-test failed")

// errNoProber is the failure when nothing can start the self-test process.
// Refusing is the only safe reading: a daemon that skipped the check would be
// claiming reliability it never established.
var errNoProber = errors.New("no self-test prober is configured")

// Prober starts a process that, once released, opens path read-only, opens
// SelfTestDir, connects to SelfTestAddr, executes a program and exits. path
// never exists, so the first open fails with ENOENT. The process must do none
// of it before release is called: it is moved into the self-test cgroup
// first. wait reaps it.
type Prober func(ctx context.Context, path string) (pid int, release func() error, wait func() error, err error)

// SelfTest proves the critical probe reports before any session is governed,
// and records the result for status and for session creation. It must run
// before Run: it reads the telemetry stream directly.
func (d *Daemon) SelfTest(ctx context.Context) (ipc.SelfTestResult, error) {
	res, err := d.selfTest(ctx)
	res.Probe = SelfTestProbe
	res.At = d.now()
	if err != nil {
		res.Passed = false
		res.Detail = err.Error()
		err = fmt.Errorf("%w: %v", ErrSelfTestFailed, err)
	}
	d.setSelfTest(res)
	if err != nil {
		d.log.Error("telemetry self-test failed; refusing to govern", "probe", res.Probe, "detail", res.Detail)
	} else {
		d.log.Info("telemetry self-test passed", "probe", res.Probe, "latency", res.Latency, "detail", res.Detail)
	}
	return res, err
}

func (d *Daemon) selfTest(ctx context.Context) (ipc.SelfTestResult, error) {
	c, err := d.newProbeCheck()
	if err != nil {
		return ipc.SelfTestResult{}, err
	}
	defer c.cleanup()
	if err := c.launch(ctx); err != nil {
		return ipc.SelfTestResult{}, err
	}
	deadline := time.NewTimer(d.selfTestTimeout)
	defer deadline.Stop()
	for {
		select {
		case <-ctx.Done():
			return ipc.SelfTestResult{}, ctx.Err()
		case <-deadline.C:
			return ipc.SelfTestResult{}, c.missing(d.selfTestTimeout)
		case e, ok := <-d.tel.Events():
			if !ok {
				return ipc.SelfTestResult{}, errors.New("the telemetry stream ended during the self-test")
			}
			if e.SessionID != c.sid {
				continue
			}
			if err := c.observe(&e); err != nil {
				return ipc.SelfTestResult{}, err
			}
			if len(c.waiting) == 0 {
				return c.result(), nil
			}
		}
	}
}

// selfTestPrefix starts the cgroup name of every probe check. Session IDs
// never start with it.
const selfTestPrefix = "selftest-"

// The operations the self-test process performs after the failed open. Each
// is chosen so that one probe family has to work for its record to match.
const (
	// SelfTestDir is opened, which succeeds. Only the kernel-side hook can put
	// the kernel's own name on that record.
	SelfTestDir = "/"
	// SelfTestAddr is connected to over UDP, which sends nothing.
	SelfTestAddr = "127.0.0.1"
	SelfTestPort = 9
)

// probeCheck is one run of the self-test process and the records it owes.
type probeCheck struct {
	d         *Daemon
	sid, path string
	start     time.Time
	// waiting is the probe families that have not reported.
	waiting map[string]bool
	proved  []string
	latency time.Duration
	seen    []string
	// wrong is what a probe reported instead of what happened.
	wrong error

	group    SessionGroup
	attached bool
	wait     func() error
}

func (d *Daemon) newProbeCheck() (*probeCheck, error) {
	if d.prober == nil {
		return nil, errNoProber
	}
	tag, err := randomTag()
	if err != nil {
		return nil, err
	}
	c := &probeCheck{
		d: d, sid: selfTestPrefix + tag, start: d.now(),
		path:    filepath.Join(os.TempDir(), "allseer-selftest-"+tag, "absent"),
		waiting: map[string]bool{SelfTestProbe: true},
	}
	// The open probe is never optional. The others are proved where the host
	// attached them; a missing one is already reported as degraded coverage.
	for _, f := range d.tel.Coverage().Families {
		switch f.Name {
		case telemetry.FamilyFileOpen, telemetry.FamilyConnect, telemetry.FamilyProcExec:
			if f.Complete {
				c.waiting[f.Name] = true
			}
		}
	}
	return c, nil
}

// launch starts the self-test process inside its own tracked cgroup and lets
// it run.
func (c *probeCheck) launch(ctx context.Context) error {
	g, err := c.d.groups.Create(c.sid)
	if err != nil {
		return fmt.Errorf("creating the self-test cgroup: %w", err)
	}
	c.group = g
	pid, release, wait, err := c.d.prober(ctx, c.path)
	if err != nil {
		return fmt.Errorf("starting the self-test process: %w", err)
	}
	c.wait = wait
	if err := g.Adopt(pid); err != nil {
		return fmt.Errorf("moving the self-test process into its cgroup: %w", err)
	}
	if err := c.d.tel.AttachCgroup(ctx, c.sid, g.CgroupID(), int32(pid)); err != nil {
		return fmt.Errorf("attaching telemetry to the self-test cgroup: %w", err)
	}
	c.attached = true
	if err := release(); err != nil {
		return fmt.Errorf("releasing the self-test process: %w", err)
	}
	return nil
}

// cleanup stops the process and removes what launch set up.
func (c *probeCheck) cleanup() {
	ctx := context.Background()
	if c.attached {
		_ = c.d.tel.DetachSession(ctx, c.sid)
	}
	if c.group == nil {
		return
	}
	_ = c.group.Kill(ctx)
	if c.wait != nil {
		_ = c.wait()
	}
	_ = c.group.Remove()
}

// observe matches one record against what is still owed. An error means a
// probe reported, and reported the wrong thing.
func (c *probeCheck) observe(e *event.Event) error {
	switch {
	case e.File != nil && e.File.Path == c.path:
		// It has to be the probe's record, with the probe's return value; one
		// from the kernel-side hook would mean the critical path was not the
		// one that reported.
		switch {
		case e.File.KernelPath || e.Result.OutcomeUnobserved:
			c.seen = append(c.seen, "a kernel-hook record with no outcome")
			return nil
		case e.Capability != capability.KindFileRead:
			return fmt.Errorf("the open of %s was reported as %s, not %s", c.path, e.Capability, capability.KindFileRead)
		case e.Result.Succeeded || e.Result.Errno != "ENOENT":
			return fmt.Errorf("the open of %s was reported with result %+v, not ENOENT", c.path, e.Result)
		}
		c.latency = c.d.now().Sub(c.start)
		c.prove(SelfTestProbe)
	case e.File != nil && e.File.Path == SelfTestDir && e.File.KernelPath:
		c.prove(telemetry.FamilyFileOpen)
	case e.Network != nil && e.Network.DestAddr == SelfTestAddr && e.Network.DestPort == SelfTestPort &&
		!e.Result.OutcomeUnobserved:
		c.prove(telemetry.FamilyConnect)
	case e.Capability == capability.KindProcessExec:
		c.prove(telemetry.FamilyProcExec)
	}
	return nil
}

func (c *probeCheck) prove(family string) {
	if c.waiting[family] {
		delete(c.waiting, family)
		c.proved = append(c.proved, family)
	}
}

func (c *probeCheck) missing(after time.Duration) error {
	families := make([]string, 0, len(c.waiting))
	for f := range c.waiting {
		families = append(families, f)
	}
	sort.Strings(families)
	detail := fmt.Sprintf("no record from the %s probe within %s", strings.Join(families, ", "), after)
	if c.waiting[SelfTestProbe] {
		detail += "; the failed open of " + c.path + " went unreported"
	}
	if len(c.seen) > 0 {
		detail += "; saw only: " + fmt.Sprint(c.seen)
	}
	return errors.New(detail)
}

func (c *probeCheck) result() ipc.SelfTestResult {
	sort.Strings(c.proved)
	return ipc.SelfTestResult{
		Passed: true, Probe: SelfTestProbe, Latency: c.latency, At: c.d.now(), Proved: c.proved,
		Detail: fmt.Sprintf("a failed open of %s was reported by the %s probe with ENOENT", c.path, SelfTestProbe),
	}
}

func (d *Daemon) setSelfTest(res ipc.SelfTestResult) {
	d.mu.Lock()
	d.selfTestResult = res
	d.mu.Unlock()
}

// selfTestPassed reports whether the latest self-test established that the
// critical probes report. Nothing is governed until it has.
func (d *Daemon) selfTestPassed() (ipc.SelfTestResult, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.selfTestResult, d.selfTestResult.Passed
}

func randomTag() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
