//go:build linux && ebpf

package telemetry

// Runtime tests for what privilege calls did, made by the programs that make
// them, and for the mount namespaces only the copy_mnt_ns hook sees.

import (
	"io"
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

// asNobody runs a command as an ordinary user.
func asNobody(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	return cmd
}

// setUserID copies a program to a file that runs as root for everyone.
func setUserID(t *testing.T, program string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/var/tmp", "allseer-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	src, err := os.Open(program)
	if err != nil {
		t.Skip(err)
	}
	defer src.Close()
	path := filepath.Join(dir, "p")
	dst, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o700)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(dst, src)
	if err = joinErr(err, dst.Close(), os.Chmod(dir, 0o755), os.Chmod(path, 0o755|os.ModeSetuid)); err != nil {
		t.Fatal(err)
	}
	return path
}

func joinErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// effects runs cmd and returns the effect of every privilege call it made once
// it was the program asked for, in order and without repeats.
func effects(t *testing.T, records <-chan []byte, cmd *exec.Cmd) []event.PrivEffect {
	t.Helper()
	out, _ := cmd.CombinedOutput()
	var got []event.PrivEffect
	collectUntil(t, records, time.Second, func(d decoded) bool {
		if d.event.Domain == capability.DomainPrivilege && int(d.event.Process.PID) == cmd.Process.Pid &&
			d.event.Process.Comm == filepath.Base(cmd.Path) && !slices.Contains(got, d.event.Privil.Effect) {
			got = append(got, d.event.Privil.Effect)
		}
		return false
	})
	if len(got) == 0 {
		t.Fatalf("%v made no privilege call: %s", cmd.Args, out)
	}
	return got
}

func TestRuntimePrivilegeCallsSayWhatTheyGained(t *testing.T) {
	l, records := attachPrivPairs(t)
	trackThisCgroup(t, l)

	t.Run("ping gives up what its file gave it", func(t *testing.T) {
		ping, err := exec.LookPath("ping")
		if err != nil {
			t.Skip(err)
		}
		if got := effects(t, records, asNobody(ping, "-c1", "-W1", "127.0.0.1")); !slices.Equal(got, []event.PrivEffect{event.PrivNoGain}) {
			t.Errorf("effects %q, want no gain", got)
		}
	})
	t.Run("an ordinary user may not become root", func(t *testing.T) {
		// setpriv first sets the capabilities it already has.
		if got := effects(t, records, asNobody("/usr/bin/setpriv", "--reuid", "0", "/bin/true")); !slices.Equal(got, []event.PrivEffect{event.PrivNoGain, event.PrivRefused}) {
			t.Errorf("effects %q, want refused last", got)
		}
	})
	t.Run("a set-user-ID program makes its caller root", func(t *testing.T) {
		p := setUserID(t, "/usr/bin/setpriv")
		if got := effects(t, records, asNobody(p, "--reuid", "0", "/bin/true")); !slices.Contains(got, event.PrivGained) {
			t.Errorf("effects %q, want a gain among them", got)
		}
	})
}

// Mounts of its own let a process give a file another name. unshare is
// reported once, by its own pair, and other namespaces from clone are not.
func TestRuntimeCloneIntoItsOwnMountsIsReported(t *testing.T) {
	l, records := loadAndAttachPrograms(t, append(ProgPrivPairs(), ProgMountNS)...)
	run := func(clone, unshare uintptr) {
		t.Helper()
		cmd := exec.Command("/bin/true")
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: clone, Unshareflags: unshare}
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
	}
	seen := func() []string {
		t.Helper()
		var got []string
		collectUntil(t, records, 2*time.Second, func(d decoded) bool {
			// A clone is seen in the parent, an unshare in the child.
			mine := d.event.Process.PID == int32(os.Getpid()) || d.event.Process.PPID == int32(os.Getpid())
			if d.event.Capability != capability.KindPrivNamespace || !mine {
				return false
			}
			p := d.event.Privil
			clone := p.Operation == "clone"
			if p.Effect != event.PrivUnknown || !strings.Contains(p.NamespaceType, "mount") || d.event.Result.OutcomeUnobserved != clone {
				t.Errorf("%+v with result %+v, want a mount namespace, no effect, and a result for unshare only", p, d.event.Result)
			}
			got = append(got, p.Operation)
			return clone
		})
		return got
	}

	key, value := trackedKV(currentCgroupID(t) ^ 0xDEADBEEF)
	if err := l.UpdateMap(t.Context(), MapTrackedCgroups, key, value); err != nil {
		t.Fatal(err)
	}
	run(syscall.CLONE_NEWNS, 0)
	if got := seen(); len(got) != 0 {
		t.Errorf("an untracked cgroup produced %q", got)
	}

	trackThisCgroup(t, l)
	run(syscall.CLONE_NEWUTS, 0)
	run(0, syscall.CLONE_NEWNS)
	run(syscall.CLONE_NEWNS, 0)
	if got := seen(); !slices.Equal(got, []string{"unshare", "clone"}) {
		t.Errorf("reported %q, want unshare and clone once each", got)
	}
}
