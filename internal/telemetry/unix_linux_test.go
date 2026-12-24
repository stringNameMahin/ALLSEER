//go:build linux && ebpf

package telemetry

// Runtime tests for naming what is not an ordinary file: the unix socket a
// connect reached, and a pipe opened through /proc. Also for charging lost
// records to the cgroup that lost them.

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stringNameMahin/ALLSEER/pkg/capability"
)

func unixListener(t *testing.T, name string) {
	t.Helper()
	ln, err := net.Listen("unix", name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
}

// Whatever a process calls a socket, the record says where it is bound.
func TestRuntimeUnixConnectIsReportedByTheKernelsName(t *testing.T) {
	dir := realDir(t)
	sock := filepath.Join(dir, "real.sock")
	unixListener(t, sock)
	link := filepath.Join(dir, "innocent")
	if err := os.Symlink(sock, link); err != nil {
		t.Fatal(err)
	}
	unixListener(t, "@allseer-test-"+strconv.Itoa(os.Getpid()))

	l, records := loadAndAttachPrograms(t, ProgConnectEnter, ProgConnectExit, ProgSocketConnect, ProgUnixConnect)
	t.Chdir(dir)
	trackThisCgroup(t, l)
	thread := newLockedThread(t)

	abstract := "allseer-test-" + strconv.Itoa(os.Getpid())
	for _, c := range []struct {
		name, passed, shown, resolved string
		ret                           int
	}{
		{"its own name", sock, sock, sock, 0},
		{"a symlink", link, sock, sock, 0},
		{"a relative symlink", "innocent", sock, sock, 0},
		{"abstract", "\x00" + abstract, "@" + abstract, "/@abstract/" + abstract, 0},
		{"nothing listens", dir + "/none", dir + "/none", dir + "/none", -int(syscall.ENOENT)},
	} {
		t.Run(c.name, func(t *testing.T) {
			sa := sockaddrUnix(c.passed)[:2+len(c.passed)]
			if ret := thread.connectFrom(t, syscall.AF_UNIX, sa, len(sa)); ret != c.ret {
				t.Fatalf("connect returned %v, want %d", syscall.Errno(-ret), c.ret)
			}
			got := oneConnect(t, records, thread.tid, 2*time.Second).event
			if got.Capability != capability.KindIPCUnixSock || got.File == nil {
				t.Fatalf("event = %s with file %+v", got.Capability, got.File)
			}
			if err := (&PathEnricher{}).Enrich(t.Context(), got); err != nil {
				t.Fatal(err)
			}
			if got.File.Path != c.shown || got.File.ResolvedPath != c.resolved {
				t.Errorf("named %q resolved %q, want %q and %q", got.File.Path, got.File.ResolvedPath, c.shown, c.resolved)
			}
		})
	}
}

// The longest name a socket address holds arrives whole. It has no room for a
// terminator, so the kernel is given the exact length.
func TestRuntimeUnixConnectKeepsTheLongestName(t *testing.T) {
	l, records := loadAndAttachPrograms(t, ProgConnectEnter, ProgConnectExit, ProgSocketConnect)
	trackThisCgroup(t, l)
	thread := newLockedThread(t)
	name := "/tmp/"
	for len(name) < 108 {
		name += "x"
	}
	sa := sockaddrUnix(name)
	if ret := thread.connectFrom(t, syscall.AF_UNIX, sa, len(sa)); ret != -int(syscall.ENOENT) {
		t.Fatalf("connect returned %v", syscall.Errno(-ret))
	}
	if got := oneConnect(t, records, thread.tid, 2*time.Second).event; got.File == nil || got.File.Path != name {
		t.Errorf("file = %+v, want all 108 bytes of the name", got.File)
	}
}

// A pipe opened through /proc has no file name, so the record keeps the name
// it was opened by and says so, closed or not.
func TestRuntimeOwnPipeIsNamedByItsDescriptor(t *testing.T) {
	l, records := loadAndAttachPrograms(t, ProgOpenatEnter, ProgOpenatExit, ProgFileOpen)
	trackThisCgroup(t, l)
	thread := newLockedThread(t)

	for _, closed := range []bool{false, true} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		path := "/dev/fd/" + strconv.Itoa(int(r.Fd()))
		want := "/proc/self/fd/" + strconv.Itoa(int(r.Fd()))
		fd := thread.open(path, syscall.O_RDONLY, 0)
		if fd < 0 {
			t.Fatalf("open %s: %v", path, syscall.Errno(-fd))
		}
		syscall.Close(fd)
		if closed {
			r.Close()
			w.Close()
		}
		got := one(t, records, path)
		if !got.File.Pseudo || got.File.KernelPath {
			t.Errorf("file = %+v, want what the caller passed, marked as no file", got.File)
		}
		if err := (&PathEnricher{}).Enrich(t.Context(), got); err != nil || got.File.ResolvedPath != want {
			t.Errorf("closed %v: resolved %q, %v; want %q", closed, got.File.ResolvedPath, err, want)
		}
		r.Close()
		w.Close()
	}
}

// Several agents starting together produce this many records in a few tens of
// milliseconds, so the default buffer has to hold them while nobody reads.
func TestRuntimeDefaultBufferHoldsAStartupSpike(t *testing.T) {
	const spike, threads = 25_000, 4
	requireRoot(t)
	obj := objectOrSkip(t)
	l := NewLoader(Config{ObjectPath: obj, RingBufferSize: DefaultRingBufferSize}, nil)
	t.Cleanup(func() { _ = l.Close() })
	if err := l.Load(t.Context(), obj); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{ProgOpenatEnter, ProgOpenatExit} {
		if err := l.Attach(t.Context(), p); err != nil {
			t.Fatal(err)
		}
	}
	trackThisCgroup(t, l)
	var done sync.WaitGroup
	for range threads {
		done.Go(func() {
			for range spike / threads {
				rawOpenat("/nonexistent-allseer", syscall.O_RDONLY, 0)
			}
		})
	}
	done.Wait()
	if lost, err := l.ReadCounter(t.Context(), MapRingbufDrops); err != nil || lost != 0 {
		t.Errorf("lost %d of %d records, %v", lost, spike, err)
	}
	records, err := l.RingBuffer(t.Context(), MapEvents)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	collectUntil(t, records, 10*time.Second, func(d decoded) bool {
		if d.event.File != nil && d.event.File.Path == "/nonexistent-allseer" {
			n++
		}
		return n == spike
	})
	if n != spike {
		t.Errorf("read %d of %d records", n, spike)
	}
}

// The kernel counts a lost record against the cgroup whose process lost it.
func TestRuntimeLostRecordsAreCountedPerCgroup(t *testing.T) {
	requireRoot(t)
	obj := objectOrSkip(t)
	ctx := t.Context()
	l := NewLoader(Config{ObjectPath: obj, RingBufferSize: os.Getpagesize()}, nil)
	t.Cleanup(func() { _ = l.Close() })
	if err := l.Load(ctx, obj); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{ProgOpenatEnter, ProgOpenatExit} {
		if err := l.Attach(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	mine := trackThisCgroup(t, l)
	other, zero := trackedKV(mine + 1<<40)
	if err := l.UpdateMap(ctx, MapTrackedCgroups, other, zero); err != nil {
		t.Fatal(err)
	}
	thread := newLockedThread(t)
	thread.do(func() {
		for range 256 {
			rawOpenat("/nonexistent-allseer", syscall.O_RDONLY, 0)
		}
	})
	count := func(key []byte) uint64 {
		t.Helper()
		v, err := l.LookupMap(ctx, MapTrackedCgroups, key)
		if err != nil || len(v) != 8 {
			t.Fatalf("LookupMap = % x, %v", v, err)
		}
		return binary.NativeEndian.Uint64(v)
	}
	total, err := l.ReadCounter(ctx, MapRingbufDrops)
	if err != nil || total == 0 {
		t.Fatalf("ReadCounter = %d, %v; the burst lost nothing", total, err)
	}
	key, _ := trackedKV(mine)
	if n := count(key); n != total {
		t.Errorf("this cgroup lost %d records, the ring lost %d", n, total)
	}
	if n := count(other); n != 0 {
		t.Errorf("an idle cgroup is charged %d records", n)
	}
	missing, _ := trackedKV(mine + 2<<40)
	if _, err := l.LookupMap(ctx, MapTrackedCgroups, missing); !errors.Is(err, ErrMapKeyNotFound) {
		t.Errorf("LookupMap of an unknown cgroup = %v, want ErrMapKeyNotFound", err)
	}
	if _, err := l.LookupMap(ctx, MapTrackedCgroups, key[:4]); !errors.Is(err, ErrMapValueSize) {
		t.Errorf("LookupMap with a short key = %v, want ErrMapValueSize", err)
	}
}
