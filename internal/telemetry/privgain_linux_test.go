//go:build linux && ebpf

package telemetry

// Runtime tests for privileges gained without one of the credential calls the
// pairs watch: by the program's own file, and by calls no tracepoint reports.

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/event"
)

// gainProbes is every probe that can report a privilege, with the exec probe.
func gainProbes() []string {
	return append(ProgPrivPairs(), ProgExecCreds, ProgCredCommit, ProgMountNS, ProgProcExec)
}

// privilegesOf runs cmd and returns what was reported of its process from its
// exec on, the exec itself as "exec".
func privilegesOf(t *testing.T, records <-chan []byte, cmd *exec.Cmd) (ops []string, events []*event.Event) {
	t.Helper()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %v: %s", cmd.Args, err, out)
	}
	started := false
	collectUntil(t, records, time.Second, func(d decoded) bool {
		if int(d.event.Process.PID) != cmd.Process.Pid {
			return false
		}
		if d.event.Capability == capability.KindProcessExec {
			started = true
			ops, events = append(ops, "exec"), append(events, d.event)
		} else if started && d.event.Privil != nil {
			ops, events = append(ops, d.event.Privil.Operation), append(events, d.event)
		}
		return false
	})
	if !started {
		t.Fatalf("no exec of %v was reported", cmd.Args)
	}
	return ops, events
}

// A program whose file makes it root for everyone is reported as that, right
// after its exec and once.
func TestRuntimeAProgramWithMoreRightsThanItsUserIsReported(t *testing.T) {
	l, records := loadAndAttachPrograms(t, gainProbes()...)
	program := setUserID(t, "/usr/bin/true")
	if err := asNobody(program).Run(); err != nil {
		t.Fatal(err)
	}
	collectUntil(t, records, time.Second, func(d decoded) bool {
		t.Errorf("an untracked cgroup produced %s", d.event.Capability)
		return false
	})
	trackThisCgroup(t, l)

	check := func(name string, cmd *exec.Cmd, wantUID int32) {
		t.Helper()
		ops, evs := privilegesOf(t, records, cmd)
		if !slices.Equal(ops, []string{"exec", event.PrivOpExec}) {
			t.Errorf("%s: reported %q, want the exec and then what it gained", name, ops)
			return
		}
		e := evs[1]
		if e.Capability != capability.KindPrivEscalate || e.Privil.Effect != event.PrivGained || !e.Result.Succeeded ||
			e.Result.OutcomeUnobserved || e.Process.Comm != filepath.Base(cmd.Path) || e.KernelTimestamp < evs[0].KernelTimestamp ||
			e.Privil.OldUID != 65534 || e.Privil.NewUID != wantUID {
			t.Errorf("%s: %+v of %+v with result %+v", name, e.Privil, e.Process, e.Result)
		}
	}
	check("set-user-ID", asNobody(program), 0)
	if err := os.Chmod(program, 0o755|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	check("set-group-ID", asNobody(program), 65534)
	if ping, err := exec.LookPath("ping"); err == nil {
		if out, _ := exec.Command("getcap", ping).Output(); strings.Contains(string(out), "cap_net_raw") {
			ops, evs := privilegesOf(t, records, asNobody(ping, "-c1", "-W1", "127.0.0.1"))
			if ops[1] != event.PrivOpExec || !slices.Contains(evs[1].Privil.CapabilitiesAdded, "CAP_NET_RAW") {
				t.Errorf("a program with a file capability: %q, %+v", ops, evs[1].Privil)
			}
		}
	}

	// One that has nothing to give says nothing, and neither does root.
	if err := os.Chmod(program, 0o755); err != nil {
		t.Fatal(err)
	}
	if ops, _ := privilegesOf(t, records, asNobody(program)); !slices.Equal(ops, []string{"exec"}) {
		t.Errorf("an ordinary program: %q", ops)
	}
	if err := os.Chmod(program, 0o755|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	if ops, _ := privilegesOf(t, records, exec.Command(program)); !slices.Equal(ops, []string{"exec"}) {
		t.Errorf("the same program for root: %q", ops)
	}
	// No entry may stay behind for the thread's next call to find.
	it := privScratchMap(t, l).Iterator()
	for it.Next() {
		t.Error("an entry was left in priv_scratch")
	}
}

// calls makes one call named by its argument, the way the tracepoints do not
// see: as a 32-bit program would, or as an operation they are not attached to.
const calls = `
#define _GNU_SOURCE
#include <errno.h>
#include <string.h>
#include <sys/fsuid.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <sched.h>
static long old(long nr, long a, long b, long c) {
	long ret;
	__asm__ volatile("int $0x80" : "=a"(ret) : "a"(nr), "b"(a), "c"(b), "d"(c) : "r8", "r9", "r10", "r11", "memory");
	return ret;
}
int main(int argc, char **argv) {
	const char *what = argc > 1 ? argv[1] : "";
	if (!strcmp(what, "setresuid32")) return old(208, 0, 0, 0) != 0;
	if (!strcmp(what, "setresuid")) return syscall(SYS_setresuid, 0, 0, 0) != 0;
	if (!strcmp(what, "unshare32-user")) return old(310, CLONE_NEWUSER, 0, 0) != 0;
	if (!strcmp(what, "unshare32-mounts")) return old(310, CLONE_NEWUSER | CLONE_NEWNS, 0, 0) != 0;
	if (!strcmp(what, "unshare")) return syscall(SYS_unshare, CLONE_NEWUSER) != 0;
	if (!strcmp(what, "fsuid")) { setfsuid(1); return setfsuid(1) != 1; }
	if (!strcmp(what, "keyring")) return syscall(SYS_keyctl, 1, 0) < 0;
	if (!strcmp(what, "drop")) return prctl(PR_CAPBSET_DROP, 0) != 0;
	return 99;
}
`

// A 32-bit call goes past every syscall tracepoint, and any 64-bit program can
// make one. What it gained is caught where the kernel takes it into use.
func TestRuntimeCallsNoTracepointSeesAreReported(t *testing.T) {
	requireRoot(t)
	dir, err := os.MkdirTemp("/var/tmp", "allseer-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	built, source := filepath.Join(dir, "calls"), filepath.Join(dir, "calls.c")
	if err := joinErr(os.Chmod(dir, 0o755), os.WriteFile(source, []byte(calls), 0o644)); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cc", "-o", built, source).CombinedOutput(); err != nil {
		t.Skipf("cc: %v: %s", err, out)
	}
	asRoot := setUserID(t, built)
	l, records := loadAndAttachPrograms(t, gainProbes()...)
	trackThisCgroup(t, l)

	if err := asNobody(built, "unshare32-user").Run(); err != nil {
		t.Skipf("no 32-bit calls, or no user namespaces, on this kernel: %v", err)
	}
	for _, tc := range []struct {
		program, call string
		want          []string
		kind          capability.Kind
		effect        event.PrivEffect
		namespace     string
	}{
		{asRoot, "setresuid32", []string{"exec", "execve", "commit_creds"}, capability.KindPrivEscalate, event.PrivGained, ""},
		{asRoot, "setresuid", []string{"exec", "execve", "setresuid"}, capability.KindPrivSetuid, event.PrivGained, ""},
		{built, "unshare32-user", []string{"exec", "commit_creds"}, capability.KindPrivNamespace, event.PrivUnknown, "user"},
		{built, "unshare32-mounts", []string{"exec", "clone", "commit_creds"}, capability.KindPrivNamespace, event.PrivUnknown, "user"},
		// Root holds every capability already, so only the namespace changes.
		{asRoot, "unshare32-user", []string{"exec", "execve", "commit_creds"}, capability.KindPrivNamespace, event.PrivUnknown, "user"},
		{built, "unshare", []string{"exec", "unshare"}, capability.KindPrivNamespace, event.PrivUnknown, "user"},
		// Another user's files. No probe is on this call.
		{asRoot, "fsuid", []string{"exec", "execve", "commit_creds"}, capability.KindPrivEscalate, event.PrivGained, ""},
		{built, "keyring", []string{"exec"}, "", "", ""},
		{asRoot, "drop", []string{"exec", "execve"}, "", "", ""},
	} {
		ops, evs := privilegesOf(t, records, asNobody(tc.program, tc.call))
		if !slices.Equal(ops, tc.want) {
			t.Errorf("%s: reported %q, want %q", tc.call, ops, tc.want)
			continue
		}
		if tc.kind == "" {
			continue
		}
		if e := evs[len(evs)-1]; e.Capability != tc.kind || e.Privil.Effect != tc.effect || !e.Result.Succeeded ||
			e.Result.OutcomeUnobserved || e.Privil.NamespaceType != tc.namespace {
			t.Errorf("%s: %s with %+v and result %+v", tc.call, e.Capability, e.Privil, e.Result)
		}
	}
}

// The kernel skips a probe that is already at work on the CPU. An open whose
// second half was skipped is reported at the thread's next open, connect or
// exit. Leaving that half unattached is the same thing on every open.
func TestRuntimeAnOpenWhoseExitWasSkippedIsStillReported(t *testing.T) {
	l, records := loadAndAttachPrograms(t, ProgOpenatEnter, ProgFileOpen, ProgConnectEnter, ProgProcExit)
	first, last := existingFile(t, "allseer-unfinished-first"), existingFile(t, "allseer-unfinished-last")
	absent := first + "-absent"
	thread := newLockedThread(t)
	trackThisCgroup(t, l)

	unfinished := func(path string, kernelName bool) {
		t.Helper()
		var got []*event.Event
		collectUntil(t, records, time.Second, func(d decoded) bool {
			if d.event.File != nil && d.event.File.Path == path && int(d.event.Process.TID) == thread.tid {
				got = append(got, d.event)
			}
			return false
		})
		if len(got) != 1 {
			t.Fatalf("%s was reported %d times, want once", path, len(got))
		}
		if e := got[0]; !e.Result.OutcomeUnobserved || e.File.KernelPath != kernelName ||
			e.Capability != capability.KindFileRead {
			t.Errorf("%s: %s with %+v, result %+v", path, e.Capability, e.File, e.Result)
		}
	}
	thread.open(first, syscall.O_RDONLY, 0)
	thread.open(absent, syscall.O_RDONLY, 0)
	unfinished(first, true)
	thread.do(func() {
		fd, _ := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
		_ = syscall.Connect(fd, &syscall.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 1}})
		_ = syscall.Close(fd)
	})
	unfinished(absent, false)
	requireNoScratchEntry(t, scratchMap(t, l), scratchKey(os.Getpid(), thread.tid), "after the connect")

	// The last open of a process has only its exit to be reported at.
	cmd := exec.Command("/bin/cat", last)
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	thread.tid = cmd.Process.Pid
	unfinished(last, true)
	requireNoScratchEntry(t, scratchMap(t, l), scratchKey(thread.tid, thread.tid), "after the process ended")
}

// The count is read from the running programs, so an idle one has none and a
// detached one is not asked.
func TestRuntimeSkippedRunsCanBeRead(t *testing.T) {
	l, _ := loadAndAttachPrograms(t, ProgOpenatEnter, ProgOpenatExit)
	if fd := mustProgram(t, l, ProgOpenatExit); recursionMisses(fd) > 1000 {
		t.Errorf("%d skipped runs just after loading", recursionMisses(fd))
	}
	if err := l.Detach(t.Context(), ProgOpenatExit); err != nil {
		t.Fatal(err)
	}
	for _, p := range l.Probes() {
		if p.Name == ProgOpenatExit && p.Attached || p.Name == ProgOpenatEnter && !p.Attached {
			t.Errorf("after detaching %s: %+v", ProgOpenatExit, p)
		}
	}
	if err := l.Detach(t.Context(), ProgOpenatExit); err != nil {
		t.Errorf("detaching it again: %v", err)
	}
	if err := l.Attach(t.Context(), ProgOpenatExit); err != nil {
		t.Errorf("attaching it again: %v", err)
	}
}

func mustProgram(t *testing.T, l *BPFLoader, name string) int {
	t.Helper()
	p, err := l.module.GetProgram(name)
	if err != nil {
		t.Fatal(err)
	}
	return p.FileDescriptor()
}
