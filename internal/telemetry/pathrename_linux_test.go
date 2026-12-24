//go:build linux && ebpf

package telemetry

// Runtime tests for the security_path_rename hook: the file moved and the name
// it moved to, by the kernel's own names, whichever entry point made the move.

import (
	"os"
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

const (
	ioringOpRenameat = 35
	renameExchange   = 2
)

func sysRenameat2() uintptr {
	if runtime.GOARCH == "amd64" {
		return 316
	}
	return 276
}

// renameat2 calls renameat2(2) on the pinned thread and returns 0 or -errno.
func (lt *lockedThread) renameat2(oldpath, newpath string, flags int) int {
	var ret int
	lt.do(func() {
		o, err1 := syscall.BytePtrFromString(oldpath)
		n, err2 := syscall.BytePtrFromString(newpath)
		if err1 != nil || err2 != nil {
			ret = -int(syscall.EINVAL)
			return
		}
		_, _, errno := syscall.Syscall6(sysRenameat2(), uintptr(fdcwd()), uintptr(unsafe.Pointer(o)),
			uintptr(fdcwd()), uintptr(unsafe.Pointer(n)), uintptr(flags), 0)
		runtime.KeepAlive(o)
		runtime.KeepAlive(n)
		ret = -int(errno)
	})
	return ret
}

// renames returns the rename records whose source is src.
func renames(t *testing.T, records <-chan []byte, src string) []*event.Event {
	t.Helper()
	var found []*event.Event
	collectUntil(t, records, time.Second, func(d decoded) bool {
		if d.event.Capability == capability.KindFileRename && d.event.File != nil && d.event.File.Path == src {
			if abi.EventType(d.raw.Type) != abi.EvtFileRename {
				t.Errorf("type = %s", abi.EventType(d.raw.Type))
			}
			found = append(found, d.event)
		}
		return len(found) > 1
	})
	return found
}

func TestRuntimeRenamesAreReportedByTheKernelsNames(t *testing.T) {
	l, records := loadAndAttachPrograms(t, ProgPathRename)
	trackThisCgroup(t, l)
	thread := newLockedThread(t)

	// A name past the 511 bytes the directory walk holds.
	deep := func(dir string) string {
		for range 4 {
			dir = filepath.Join(dir, strings.Repeat("d", 200))
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	for _, tc := range []struct {
		name     string
		exchange bool
		dst      func(dir string) string
		move     func(src, dst string) int
	}{
		{"rename", false, nil, func(src, dst string) int {
			var errno syscall.Errno
			thread.do(func() { errno, _ = syscall.Rename(src, dst).(syscall.Errno) })
			return -int(errno)
		}},
		{"renameat2", false, nil, func(src, dst string) int { return thread.renameat2(src, dst, 0) }},
		{"through a symlinked directory", false, nil, func(src, dst string) int {
			link := filepath.Join(filepath.Dir(src), "alias")
			if err := os.Symlink(filepath.Dir(dst), link); err != nil {
				t.Fatal(err)
			}
			return thread.renameat2(src, filepath.Join(link, filepath.Base(dst)), 0)
		}},
		{"long path", false, deep, func(src, dst string) int { return thread.renameat2(src, dst, 0) }},
		{"exchange", true, nil, func(src, dst string) int {
			if err := os.WriteFile(dst, []byte("y"), 0o600); err != nil {
				t.Fatal(err)
			}
			return thread.renameat2(src, dst, renameExchange)
		}},
		{"io_uring", false, nil, func(src, dst string) int {
			return newUring(t).pathPair(t, ioringOpRenameat, src, dst)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, src := newLinkSource(t)
			var st syscall.Stat_t
			if err := syscall.Stat(src, &st); err != nil {
				t.Fatal(err)
			}
			into := filepath.Join(dir, "into")
			if err := os.Mkdir(into, 0o755); err != nil {
				t.Fatal(err)
			}
			if tc.dst != nil {
				into = tc.dst(into)
			}
			dst := filepath.Join(into, "moved")
			if ret := tc.move(src, dst); ret != 0 {
				t.Fatalf("rename: %v", syscall.Errno(-ret))
			}
			got := renames(t, records, src)
			if len(got) != 1 {
				t.Fatalf("%d rename records for %s, want 1", len(got), src)
			}
			f := got[0].File
			if f.NewPath != dst || f.Truncated || !f.KernelPath || f.Inode != st.Ino || f.Exchanged != tc.exchange {
				t.Errorf("rename record = %+v, want %s -> %s inode %d exchanged %v", f, src, dst, st.Ino, tc.exchange)
			}
			if !got[0].Result.OutcomeUnobserved {
				t.Errorf("result = %+v, want the outcome unobserved", got[0].Result)
			}
		})
	}
}

// The hook filters on the cgroup like every other program.
func TestRuntimeRenameFromAnUntrackedCgroupIsNotReported(t *testing.T) {
	dir, src := newLinkSource(t)
	l, records := loadAndAttachPrograms(t, ProgPathRename)
	key, value := trackedKV(currentCgroupID(t) ^ 0xDEADBEEF)
	if err := l.UpdateMap(t.Context(), MapTrackedCgroups, key, value); err != nil {
		t.Fatal(err)
	}
	if ret := newLockedThread(t).renameat2(src, filepath.Join(dir, "unseen"), 0); ret != 0 {
		t.Fatalf("rename: %v", syscall.Errno(-ret))
	}
	if got := renames(t, records, src); len(got) != 0 {
		t.Fatalf("an untracked cgroup produced %d rename records", len(got))
	}
}
