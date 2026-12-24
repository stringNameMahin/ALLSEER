//go:build linux && ebpf

package telemetry

// Runtime tests for the hooks that report an operation on one name: removing a
// file, changing its permissions, emptying it and making a symbolic link.

import (
	"encoding/binary"
	"fmt"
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
	ioringOpUnlinkat  = 36
	ioringOpSymlinkat = 38
	atRemoveDir       = 0x200
)

// removeAt submits one IORING_OP_UNLINKAT. No unlink syscall is made.
func (r *uring) removeAt(t *testing.T, path string, flags uint32) int {
	t.Helper()
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	sqe := r.sqes[:sqeSize]
	clear(sqe)
	sqe[0] = ioringOpUnlinkat
	*(*int32)(unsafe.Pointer(&sqe[4])) = int32(fdcwd())
	*(*uint64)(unsafe.Pointer(&sqe[16])) = uint64(uintptr(unsafe.Pointer(p)))
	*(*uint32)(unsafe.Pointer(&sqe[28])) = flags
	res := r.submitOne(t)
	runtime.KeepAlive(p)
	return int(res)
}

// on runs fn on the pinned thread and returns 0 or -errno.
func (lt *lockedThread) on(fn func() error) int {
	var errno syscall.Errno
	lt.do(func() { errno, _ = fn().(syscall.Errno) })
	return -int(errno)
}

// named returns the records of one type whose file is path.
func named(t *testing.T, records <-chan []byte, typ abi.EventType, path string) []*event.Event {
	t.Helper()
	var found []*event.Event
	dec, deadline := NewDecoder(), time.After(time.Second)
	for {
		select {
		case raw := <-records:
			ev, err := dec.Decode(raw)
			if err != nil {
				t.Errorf("a record of %d bytes: %v", len(raw), err)
				continue
			}
			if got := abi.EventType(u32(raw, abi.OffsetEventType)); ev.File == nil || ev.File.Path != path || got != typ {
				continue
			}
			if typ != abi.EvtFileSymlink && len(raw) > nameAt+len(path)+8 {
				t.Errorf("%s of a %d byte name takes %d bytes", typ, len(path), len(raw))
			}
			if !ev.Result.OutcomeUnobserved || ev.File.Truncated || !ev.File.KernelPath || ev.Process.PID != int32(os.Getpid()) {
				t.Errorf("%s = %+v by %+v, result %+v", typ, ev.File, ev.Process, ev.Result)
			}
			if found = append(found, ev); len(found) > 1 {
				return found
			}
		case <-deadline:
			return found
		}
	}
}

func oneNamed(t *testing.T, records <-chan []byte, typ abi.EventType, path string) *event.Event {
	t.Helper()
	got := named(t, records, typ, path)
	if len(got) != 1 {
		t.Fatalf("%d %s records for %s, want 1", len(got), typ, path)
	}
	return got[0]
}

func fileInode(t *testing.T, path string) uint64 {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		t.Fatal(err)
	}
	return st.Ino
}

func TestRuntimeRemovalsAreReportedByTheKernelsName(t *testing.T) {
	l, records := loadAndAttachPrograms(t, ProgPathUnlink, ProgPathRmdir)
	trackThisCgroup(t, l)
	thread := newLockedThread(t)
	unlink := func(path string) int { return thread.on(func() error { return syscall.Unlink(path) }) }

	for _, tc := range []struct {
		name   string
		dir    bool
		remove func(path string) int
		want   syscall.Errno
	}{
		{"unlink", false, unlink, 0},
		{"unlinkat", false, func(p string) int {
			return thread.on(func() error { return syscall.Unlinkat(fdcwd(), p) })
		}, 0},
		{"rmdir", true, func(p string) int { return thread.on(func() error { return syscall.Rmdir(p) }) }, 0},
		{"through a symlinked directory", false, func(p string) int {
			alias := filepath.Join(filepath.Dir(p), "alias")
			if err := os.Symlink(filepath.Dir(p), alias); err != nil {
				t.Fatal(err)
			}
			return unlink(filepath.Join(alias, filepath.Base(p)))
		}, 0},
		// The kernel says no after the hook, and the attempt is what counts.
		{"refused", true, func(p string) int {
			if err := os.WriteFile(filepath.Join(p, "in the way"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return thread.on(func() error { return syscall.Rmdir(p) })
		}, syscall.ENOTEMPTY},
		{"io_uring", false, func(p string) int { return newUring(t).removeAt(t, p, 0) }, 0},
		{"io_uring rmdir", true, func(p string) int { return newUring(t).removeAt(t, p, atRemoveDir) }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, path := newLinkSource(t)
			if tc.dir {
				path = filepath.Join(filepath.Dir(path), "directory")
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			ino := fileInode(t, path)
			if ret := tc.remove(path); ret != -int(tc.want) {
				t.Fatalf("removing returned %d, want %d", ret, -int(tc.want))
			}
			ev := oneNamed(t, records, abi.EvtFileUnlink, path)
			if ev.Capability != capability.KindFileDelete || ev.File.Inode != ino {
				t.Errorf("removal = %s %+v, want inode %d", ev.Capability, ev.File, ino)
			}
		})
	}

	// A name past the 511 bytes a relative open's directory gets.
	t.Run("long path", func(t *testing.T) {
		dir := realDir(t)
		for range 4 {
			dir = filepath.Join(dir, strings.Repeat("d", 200))
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "file")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if ret := unlink(path); ret != 0 {
			t.Fatal(syscall.Errno(-ret))
		}
		oneNamed(t, records, abi.EvtFileUnlink, path)
	})
}

func TestRuntimePermissionChangesAreReported(t *testing.T) {
	l, records := loadAndAttachPrograms(t, ProgPathChmod)
	trackThisCgroup(t, l)
	thread := newLockedThread(t)
	for name, change := range map[string]func(path string) error{
		"chmod":    func(p string) error { return syscall.Chmod(p, 0o4755) },
		"fchmodat": func(p string) error { return syscall.Fchmodat(fdcwd(), p, 0o4755, 0) },
		"fchmod": func(p string) error {
			fd, err := syscall.Open(p, syscall.O_RDONLY, 0)
			if err != nil {
				return err
			}
			defer syscall.Close(fd)
			return syscall.Fchmod(fd, 0o4755)
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, path := newLinkSource(t)
			ino := fileInode(t, path)
			if ret := thread.on(func() error { return change(path) }); ret != 0 {
				t.Fatal(syscall.Errno(-ret))
			}
			ev := oneNamed(t, records, abi.EvtFileChmod, path)
			if ev.Capability != capability.KindFileChmod || ev.File.Mode != 0o4755 || ev.File.Inode != ino {
				t.Errorf("chmod = %s %+v, want mode 4755 inode %d", ev.Capability, ev.File, ino)
			}
		})
	}

	// Runtimes set the permissions of temporary files they already removed.
	// Nobody else can reach those.
	t.Run("a file without a name", func(t *testing.T) {
		_, path := newLinkSource(t)
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if ret := thread.on(func() error { return syscall.Fchmod(int(f.Fd()), 0o600) }); ret != 0 {
			t.Fatal(syscall.Errno(-ret))
		}
		collectUntil(t, records, time.Second, func(d decoded) bool {
			t.Errorf("reported %+v", d.event.File)
			return true
		})
	})
}

// truncate empties a file nobody opened.
func TestRuntimeTruncateIsReportedAsAWrite(t *testing.T) {
	l, records := loadAndAttachPrograms(t, ProgPathTruncate, ProgFileOpen)
	trackThisCgroup(t, l)
	_, path := newLinkSource(t)
	if ret := newLockedThread(t).on(func() error { return syscall.Truncate(path, 0) }); ret != 0 {
		t.Fatal(syscall.Errno(-ret))
	}
	ev := oneNamed(t, records, abi.EvtFileWrite, path)
	if ev.Capability != capability.KindFileWrite || ev.File.OpenedReadable() || ev.File.Flags != 0x201 {
		t.Errorf("truncate = %s %+v", ev.Capability, ev.File)
	}
}

func TestRuntimeSymlinksAreReportedByTheirOwnName(t *testing.T) {
	l, records := loadAndAttachPrograms(t, ProgPathSymlink)
	trackThisCgroup(t, l)
	thread := newLockedThread(t)
	long := strings.Repeat("t/", 500)
	for _, tc := range []struct {
		name, target string
		link         func(target, path string) int
	}{
		{"symlink", "../not/there", func(target, path string) int {
			return thread.on(func() error { return syscall.Symlink(target, path) })
		}},
		{"a long target", long, func(target, path string) int {
			return thread.on(func() error { return syscall.Symlink(target, path) })
		}},
		{"io_uring", "/etc/hostname", func(target, path string) int {
			return newUring(t).symlinkat(t, target, path)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(realDir(t), "link")
			if ret := tc.link(tc.target, path); ret != 0 {
				t.Fatal(syscall.Errno(-ret))
			}
			if ev := oneNamed(t, records, abi.EvtFileSymlink, path); ev.Capability != capability.KindFileCreate || ev.File.LinkTarget != tc.target {
				t.Errorf("symlink = %s %+v, want target %s", ev.Capability, ev.File, tc.target)
			}
		})
	}
}

// symlinkat submits one IORING_OP_SYMLINKAT, which takes its two names where
// unlinkat has one.
func (r *uring) symlinkat(t *testing.T, target, path string) int {
	t.Helper()
	o, err1 := syscall.BytePtrFromString(target)
	n, err2 := syscall.BytePtrFromString(path)
	if err1 != nil || err2 != nil {
		t.Fatal("bad path")
	}
	sqe := r.sqes[:sqeSize]
	clear(sqe)
	sqe[0] = ioringOpSymlinkat
	*(*int32)(unsafe.Pointer(&sqe[4])) = int32(fdcwd())
	*(*uint64)(unsafe.Pointer(&sqe[8])) = uint64(uintptr(unsafe.Pointer(n)))
	*(*uint64)(unsafe.Pointer(&sqe[16])) = uint64(uintptr(unsafe.Pointer(o)))
	res := r.submitOne(t)
	runtime.KeepAlive(o)
	runtime.KeepAlive(n)
	return int(res)
}

// The hooks filter on the cgroup like every other program.
func TestRuntimeOneNameHooksIgnoreUntrackedCgroups(t *testing.T) {
	l, records := loadAndAttachPrograms(t, ProgPathUnlink, ProgPathRmdir, ProgPathChmod, ProgPathTruncate, ProgPathSymlink)
	key, value := trackedKV(currentCgroupID(t) ^ 0xDEADBEEF)
	if err := l.UpdateMap(t.Context(), MapTrackedCgroups, key, value); err != nil {
		t.Fatal(err)
	}
	dir, path := newLinkSource(t)
	sub := filepath.Join(dir, "sub")
	for _, fn := range []func() error{
		func() error { return syscall.Chmod(path, 0o644) },
		func() error { return syscall.Truncate(path, 0) },
		func() error { return syscall.Symlink("x", sub) },
		func() error { return syscall.Unlink(sub) },
		func() error { return syscall.Mkdir(sub, 0o700) },
		func() error { return syscall.Rmdir(sub) },
	} {
		if err := fn(); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case raw := <-records:
		t.Errorf("an untracked cgroup produced a record of %d bytes", len(raw))
	case <-time.After(time.Second):
	}
}

// A ring of 4 MiB holds 1,900 full records. Removing ten thousand files faster
// than anybody reads must not lose one, because a session that lost a record is
// stopped.
func TestRuntimeRemovingATreeLosesNothing(t *testing.T) {
	const files = 10_000
	dir := realDir(t)
	for i := range files {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%05d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l, records := loadAndAttachPrograms(t, ProgPathUnlink, ProgPathRmdir)
	trackThisCgroup(t, l)
	// Nothing reads until every file is gone.
	for i := range files {
		if err := syscall.Unlink(filepath.Join(dir, fmt.Sprintf("f%05d", i))); err != nil {
			t.Fatal(err)
		}
	}
	seen, dec := make(map[string]bool), NewDecoder()
	for len(seen) < files {
		select {
		case raw := <-records:
			ev, err := dec.Decode(raw)
			if err != nil {
				t.Fatal(err)
			}
			if filepath.Dir(ev.File.Path) == dir {
				seen[ev.File.Path] = true
			}
		case <-time.After(2 * time.Second):
			lost, _ := l.ReadCounter(t.Context(), MapRingbufDrops)
			t.Fatalf("%d of %d removals reported, %d records lost", len(seen), files, lost)
		}
	}
}

// When nobody reads for long enough the ring does fill, and what did not fit is
// counted, for everybody and for the cgroup it came from.
func TestRuntimeRemovalsThatDoNotFitAreCounted(t *testing.T) {
	const attempts = 60_000
	dir, _ := newLinkSource(t)
	l, records := loadAndAttachPrograms(t, ProgPathUnlink, ProgPathRmdir)
	id := trackThisCgroup(t, l)
	for range attempts {
		// Never succeeds, and is reported every time.
		if err := syscall.Rmdir(dir); err != syscall.ENOTEMPTY {
			t.Fatal(err)
		}
	}
	seen, dec := uint64(0), NewDecoder()
	for reading := true; reading; {
		select {
		case raw := <-records:
			if ev, err := dec.Decode(raw); err == nil && ev.File.Path == dir {
				seen++
			}
		case <-time.After(time.Second):
			reading = false
		}
	}
	lost, err := l.ReadCounter(t.Context(), MapRingbufDrops)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := trackedKV(id)
	own, err := l.LookupMap(t.Context(), MapTrackedCgroups, key)
	if err != nil {
		t.Fatal(err)
	}
	if lost == 0 || seen+lost != attempts || binary.NativeEndian.Uint64(own) != lost {
		t.Errorf("%d reported and %d counted as lost (%d by the cgroup) of %d", seen, lost, binary.NativeEndian.Uint64(own), attempts)
	}
}
