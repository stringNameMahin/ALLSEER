//go:build linux && ebpf

package telemetry

// Runtime tests for the security_ptrace_access_check hook: one program reaching
// into another is reported by the program it reached, whichever call did it.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/stringNameMahin/ALLSEER/internal/telemetry/abi"
	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/event"
)

// readMemory asks for one byte of another process's memory with
// process_vm_readv(2). The address is not mapped, so it reads nothing: the
// kernel decides whether the caller may look before it looks.
func readMemory(pid int) error {
	nr := map[string]uintptr{"amd64": 310, "arm64": 270}[runtime.GOARCH]
	var b byte
	local := syscall.Iovec{Base: &b, Len: 1}
	remote := struct{ base, len uintptr }{1 << 12, 1}
	_, _, errno := syscall.Syscall6(nr, uintptr(pid), uintptr(unsafe.Pointer(&local)), 1,
		uintptr(unsafe.Pointer(&remote)), 1, 0)
	if errno != syscall.EFAULT {
		return fmt.Errorf("process_vm_readv: %v, want EFAULT from the unmapped address", errno)
	}
	return nil
}

// sleeper starts a process that does nothing, in the cgroup given or in this
// one when that is nil.
func sleeper(t *testing.T, group *workloadCgroup) int {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	if group != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: group.fd}
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	return cmd.Process.Pid
}

// reachUp has a child open its parent's memory, which is always reported: the
// parent is in the same cgroup and is not something the child started. The
// tests end on it, so that finding nothing before it means something.
func reachUp(t *testing.T) {
	t.Helper()
	if out, err := exec.Command("bash", "-c", "exec 3</proc/$PPID/mem").CombinedOutput(); err != nil {
		t.Fatalf("opening the parent's memory: %v %s", err, out)
	}
}

// reached drains the stream up to the record reachUp left and returns the
// ptrace records before it. A program older than this test is not its own: a CI
// runner's agent shares the cgroup and looks into every new process.
func reached(t *testing.T, records <-chan []byte) []decoded {
	t.Helper()
	var all, before []decoded
	var started uint64
	collectUntil(t, records, 5*time.Second, func(d decoded) bool {
		if d.event.Capability != capability.KindProcessPtrace {
			return false
		}
		if d.event.Process.Comm == "bash" && d.event.Target.PID == int32(os.Getpid()) {
			started = d.event.Target.StartTime
			return true
		}
		all = append(all, d)
		return false
	})
	if started == 0 {
		t.Fatal("a child reaching into its parent was not reported")
	}
	for _, d := range all {
		if d.event.Process.StartTime >= started {
			before = append(before, d)
		}
	}
	return before
}

func describeReached(ds []decoded) string {
	var out []string
	for _, d := range ds {
		out = append(out, fmt.Sprintf("%s (%d) into %+v", d.event.Process.Comm, d.event.Process.PID, *d.event.Target))
	}
	return strings.Join(out, "; ")
}

func TestRuntimeReachingOutsideTheSessionIsReported(t *testing.T) {
	outside := newWorkloadCgroup(t)
	t.Cleanup(func() { outside.remove(t) })
	pid := sleeper(t, outside)
	l, records := loadAndAttachPrograms(t, ProgPtraceAccess)
	self := trackThisCgroup(t, l)
	thread := newLockedThread(t)

	for _, tc := range []struct {
		name  string
		reach func() error
	}{
		{"process_vm_readv", func() error { return readMemory(pid) }},
		{"opening its memory file", func() error {
			f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
			if err == nil {
				f.Close()
			}
			return err
		}},
		{"attaching", func() error {
			if err := syscall.PtraceAttach(pid); err != nil {
				return err
			}
			var ws syscall.WaitStatus
			if _, err := syscall.Wait4(pid, &ws, syscall.WALL, nil); err != nil {
				return err
			}
			return syscall.PtraceDetach(pid)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			thread.do(func() { err = tc.reach() })
			if err != nil {
				t.Fatal(err)
			}
			reachUp(t)
			got := reached(t, records)
			if len(got) != 1 {
				t.Fatalf("%d records, want 1: %s", len(got), describeReached(got))
			}
			d := got[0]
			if abi.EventType(d.raw.Type) != abi.EvtPtrace || d.event.Process.PID != int32(os.Getpid()) ||
				d.event.Process.CgroupID != self || !d.event.Result.OutcomeUnobserved {
				t.Errorf("type %d, caller %+v, result %+v", d.raw.Type, d.event.Process, d.event.Result)
			}
			want := event.TargetProcess{PID: int32(pid), CgroupID: outside.id, Comm: "sleep", StartTime: d.event.Target.StartTime}
			if *d.event.Target != want || !startedAt(t, pid, want.StartTime) {
				t.Errorf("target %+v, want %+v with its own start time", *d.event.Target, want)
			}
			exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
			if err != nil {
				t.Fatal(err)
			}
			if err := (&TargetEnricher{}).Enrich(t.Context(), d.event); err != nil || d.event.Target.Executable != exe {
				t.Errorf("program %q, %v; want %q", d.event.Target.Executable, err, exe)
			}
		})
	}
}

// startedAt compares a start time in nanoseconds with the one /proc shows, which
// is in hundredths of a second.
func startedAt(t *testing.T, pid int, ns uint64) bool {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Fatal(err)
	}
	after := string(b[strings.LastIndexByte(string(b), ')')+2:])
	return strings.Fields(after)[19] == fmt.Sprint(ns/uint64(10*time.Millisecond))
}

// Debuggers and strace trace what they started, and ps reads what /proc shows
// of everything. Neither is worth a question.
func TestRuntimeTracingWhatItStartedIsNotReported(t *testing.T) {
	outside := newWorkloadCgroup(t)
	t.Cleanup(func() { outside.remove(t) })
	stranger := sleeper(t, outside)
	child := sleeper(t, nil)
	nested := exec.Command("bash", "-c", "sleep 60 & echo $!; wait")
	out, err := nested.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := nested.Start(); err != nil {
		t.Fatal(err)
	}
	var grandchild int
	if _, err := fmt.Fscan(out, &grandchild); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Kill(grandchild, syscall.SIGKILL); nested.Wait() })

	l, records := loadAndAttachPrograms(t, ProgPtraceAccess)
	trackThisCgroup(t, l)
	for _, pid := range []int{child, grandchild} {
		if err := readMemory(pid); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", stranger)); err != nil {
		t.Fatal(err)
	}
	reachUp(t)
	if got := reached(t, records); len(got) != 0 {
		t.Errorf("reported: %s", describeReached(got))
	}
}

// A leak checker stops the program it is part of from a helper that shares its
// memory, so there is nothing in it the helper could not reach already.
func TestRuntimeALeakCheckerIsNotReported(t *testing.T) {
	dir := t.TempDir()
	src, bin := filepath.Join(dir, "p.c"), filepath.Join(dir, "p")
	if err := os.WriteFile(src, []byte("int main(void) { return 0; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("gcc", "-fsanitize=leak", "-o", bin, src).CombinedOutput(); err != nil {
		t.Skipf("no leak checker on this host: %v %s", err, out)
	}
	l, records := loadAndAttachPrograms(t, ProgPtraceAccess)
	trackThisCgroup(t, l)
	if out, err := exec.Command(bin).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	reachUp(t)
	if got := reached(t, records); len(got) != 0 {
		t.Errorf("reported: %s", describeReached(got))
	}
}

func TestRuntimeReachingFromAnUntrackedCgroupIsNotReported(t *testing.T) {
	outside := newWorkloadCgroup(t)
	t.Cleanup(func() { outside.remove(t) })
	pid := sleeper(t, outside)
	l, records := loadAndAttachPrograms(t, ProgPtraceAccess)
	key, value := trackedKV(currentCgroupID(t) ^ 0xDEADBEEF)
	if err := l.UpdateMap(t.Context(), MapTrackedCgroups, key, value); err != nil {
		t.Fatal(err)
	}
	if err := readMemory(pid); err != nil {
		t.Fatal(err)
	}
	var seen []decoded
	collectUntil(t, records, 2*time.Second, func(d decoded) bool {
		if d.event.Capability == capability.KindProcessPtrace {
			seen = append(seen, d)
		}
		return false
	})
	if len(seen) != 0 {
		t.Fatalf("an untracked cgroup produced: %s", describeReached(seen))
	}
}
