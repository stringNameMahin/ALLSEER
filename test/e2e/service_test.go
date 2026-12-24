package e2e

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/ipc"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
)

// service is a daemon run by systemd with the settings of the shipped unit.
type service struct {
	*daemon
	unit, config string
}

// startService runs the daemon as a transient unit built from the shipped
// unit file: every [Service] line is applied, so a sandbox setting the daemon
// cannot work under, or a supervision setting that does nothing, fails here.
// The names it owns are its own, so an installed daemon is left alone.
func startService(t *testing.T, mode string, override map[string]string) *service {
	t.Helper()
	need(t)
	if !exists("/run/systemd/system") {
		t.Skip("systemd is not running")
	}
	name := fmt.Sprintf("allseer-e2e-%d", time.Now().UnixNano())
	run := filepath.Join("/run", name)
	s := &service{unit: name + ".service", daemon: &daemon{
		socket: filepath.Join(run, "d.sock"),
		audit:  filepath.Join("/var/lib", name, "audit.jsonl"),
		log:    &bytes.Buffer{},
	}}
	s.config = filepath.Join(e.dir, name+".yaml")
	body := fmt.Sprintf("daemon:\n  socket_path: %s\naudit:\n  path: %s\ntelemetry:\n  object_path: %s\n"+
		"policy:\n  default_mode: %s\n  rule_set_path: %s\nrisk:\n  sensitivity_path: %s\n",
		s.socket, s.audit, e.object, mode,
		filepath.Join(e.repo, "configs/rules.default.yaml"), filepath.Join(e.repo, "configs/sensitivity.default.yaml"))
	if err := os.WriteFile(s.config, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	unit, err := os.ReadFile(filepath.Join(e.repo, "deploy/systemd/allseerd.service.in"))
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"--quiet", "--unit=" + s.unit, "--property=Description=ALLSEER e2e"}
	var start []string
	section := ""
	for line := range strings.Lines(string(unit)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = line
		}
		key, value, ok := strings.Cut(line, "=")
		if section != "[Service]" || !ok || strings.HasPrefix(line, "#") {
			continue
		}
		value = strings.ReplaceAll(value, "@BINDIR@", e.bin)
		value = strings.ReplaceAll(value, "@SYSCONFDIR@/allseerd.yaml", s.config)
		if v, ok := override[key]; ok {
			value = v
		}
		switch key {
		case "ExecStart":
			start = append(strings.Fields(value), "--cgroup-base", e.cgroups)
			continue
		case "ExecStopPost":
			value += " --cgroup-base " + e.cgroups
		case "RuntimeDirectory", "StateDirectory":
			value = name
		}
		args = append(args, "--property="+key+"="+value)
	}
	if len(start) == 0 {
		t.Fatal("the unit has no ExecStart")
	}
	t.Cleanup(func() {
		_ = exec.Command("systemctl", "stop", s.unit).Run()
		_ = exec.Command("systemctl", "reset-failed", s.unit).Run()
		if t.Failed() {
			t.Logf("service log:\n%s", filterLibbpf(s.journal()))
		}
		_ = os.RemoveAll(filepath.Join("/var/lib", name))
	})
	// Returns once the daemon has reported ready, or has failed to.
	if out, err := exec.Command("systemd-run", append(append(args, "--"), start...)...).CombinedOutput(); err != nil {
		t.Fatalf("starting the service: %v\n%s\n%s", err, out, filterLibbpf(s.journal()))
	}
	if _, err := ipc.Dial(context.Background(), s.socket); err != nil {
		t.Fatalf("systemd reports the daemon ready and its socket does not answer: %v", err)
	}
	return s
}

func (s *service) journal() string {
	out, _ := exec.Command("journalctl", "--no-pager", "-o", "cat", "-u", s.unit).CombinedOutput()
	return string(out)
}

func (s *service) show(t *testing.T, property string) string {
	t.Helper()
	out, err := exec.Command("systemctl", "show", "--value", "-p", property, s.unit).Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}

// looping starts a session whose agent leaves a detached process writing a
// counter, and returns the counter and the session's cgroup.
func (s *service) looping(t *testing.T) (r *shimRun, counter, group string) {
	t.Helper()
	ws := workspace(t)
	counter = filepath.Join(ws, "counter")
	r = shim(t, s.socket, ws, "", script(t, fmt.Sprintf(
		"(while :; do date +%%s%%N > %s; sleep 0.1; done) </dev/null >/dev/null 2>&1 &\nsleep 60", counter)))
	group = filepath.Join(e.cgroups, r.sessionID(t))
	t.Cleanup(func() { killGroup(group) })
	waitUntil(t, 10*time.Second, "the agent's loop", func() bool { return exists(counter) })
	if !ticking(t, counter) {
		t.Fatal("the agent's loop never started")
	}
	return r, counter, group
}

func waitUntil(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func isFrozen(group string) bool {
	b, _ := os.ReadFile(filepath.Join(group, "cgroup.events"))
	return strings.Contains(string(b), "frozen 1")
}

// Under the shipped unit's sandbox the daemon still governs: benign work runs
// to the end, and a credential read is caught, recorded and stopped.
func TestTheShippedUnitGoverns(t *testing.T) {
	s := startService(t, "enforce", nil)
	ws := workspace(t)
	r := shim(t, s.socket, ws, "", script(t, "echo hi > out.txt\ncat out.txt >/dev/null"))
	benign := r.sessionID(t)
	if code := r.wait(t, 30*time.Second); code != 0 {
		t.Fatalf("benign agent exit = %d\n%s", code, r.stderr.String())
	}
	if ds := s.decisions(t, benign); len(ds) == 0 {
		t.Fatal("the benign session recorded nothing")
	}

	r = shim(t, s.socket, ws, "", script(t, "cat /etc/shadow\nsleep 20"))
	sid := r.sessionID(t)
	if code := r.wait(t, 30*time.Second); code == 0 {
		t.Fatalf("the agent that read /etc/shadow ran to the end\n%s", r.stderr.String())
	}
	if d := find(s.decisions(t, sid), decision.VerdictExplicitlyDenied, "/etc/shadow"); d == nil || !d.Enforced {
		t.Fatalf("the read of /etc/shadow was not caught and stopped:\n%s", s.explain())
	}
	st, err := s.client().Status(context.Background())
	if err != nil || !st.TelemetryHealthy {
		t.Fatalf("status = %+v, %v, want healthy", st, err)
	}
	for _, f := range []string{"openat", "file_open", "connect", "proc_exec"} {
		if !strings.Contains(strings.Join(st.SelfTest.Proved, " "), f) {
			t.Errorf("the self-test did not prove the %s probe: %v", f, st.SelfTest.Proved)
		}
	}
}

// A daemon that is killed and cannot come back leaves its agents frozen. The
// configuration is gone too, which is why it cannot come back: the freeze
// must not depend on it.
func TestAgentsAreFrozenWhenTheDaemonCannotRestart(t *testing.T) {
	s := startService(t, "monitor", nil)
	_, counter, group := s.looping(t)
	if err := os.Remove(s.config); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("systemctl", "kill", "--signal=KILL", s.unit).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	waitUntil(t, 10*time.Second, "the agent to be frozen", func() bool { return isFrozen(group) })
	if ticking(t, counter) {
		t.Fatal("the agent is still running")
	}
	waitUntil(t, 30*time.Second, "the restarts to give up", func() bool { return s.show(t, "ActiveState") == "failed" })
	if !isFrozen(group) {
		t.Fatal("the agent was thawed by a daemon that could not start")
	}
}

// A daemon that hangs is killed by the watchdog, and its agents are frozen.
func TestAgentsAreFrozenWhenTheDaemonHangs(t *testing.T) {
	s := startService(t, "monitor", map[string]string{"WatchdogSec": "4"})
	_, counter, group := s.looping(t)

	// The pings keep it alive past the watchdog's limit.
	time.Sleep(6 * time.Second)
	if n := s.show(t, "NRestarts"); n != "0" {
		t.Fatalf("a working daemon was restarted %s times", n)
	}
	if out, err := exec.Command("systemctl", "kill", "--signal=STOP", s.unit).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	waitUntil(t, 20*time.Second, "the agent to be frozen", func() bool { return isFrozen(group) })
	if ticking(t, counter) {
		t.Fatal("the agent is still running")
	}
	// The next daemon starts, lists the agent, and governs again.
	waitUntil(t, 20*time.Second, "the daemon to come back", func() bool {
		_, err := ipc.Dial(context.Background(), s.socket)
		return err == nil
	})
	if out := ctl(t, s.daemon, "leftovers"); !strings.Contains(out, filepath.Base(group)) {
		t.Fatalf("the restarted daemon does not list the frozen agent:\n%s", out)
	}
}

// The self-test is repeated against the real probes while an agent runs, and
// its process shows up in no session's records.
func TestProbesAreRecheckedWhileGoverning(t *testing.T) {
	d := startDaemon(t, "enforce")
	status := func() *ipc.StatusResponse {
		t.Helper()
		st, err := d.client().Status(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	first := status().SelfTest
	ws := workspace(t)
	r := shim(t, d.socket, ws, "", script(t, "sleep 6"))
	sid := r.sessionID(t)
	waitUntil(t, 10*time.Second, "a check while governing", func() bool { return status().SelfTest.At.After(first.At) })
	st := status()
	if !st.SelfTest.Passed || !st.TelemetryHealthy || len(st.SelfTest.Proved) != 4 {
		t.Fatalf("status after the repeated check = %+v", st.SelfTest)
	}
	if code := r.wait(t, 30*time.Second); code != 0 {
		t.Fatalf("agent exit = %d\n%s", code, r.stderr.String())
	}
	for _, dec := range d.decisions(t, sid) {
		if strings.Contains(target(dec), "selftest") {
			t.Errorf("the check's process was recorded in the session: %s", target(dec))
		}
	}
	if n := status().Dispatch.Unattributed; n != 0 {
		t.Errorf("%d records of the check reached the sessions' dispatcher", n)
	}
	entries, err := os.ReadDir(e.cgroups)
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), "selftest-") {
			t.Errorf("the check left its cgroup %s behind", ent.Name())
		}
	}
}
