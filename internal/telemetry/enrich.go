package telemetry

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/stringNameMahin/ALLSEER/pkg/capability"
	"github.com/stringNameMahin/ALLSEER/pkg/event"
)

// Path resolution (ABI v3; late reads since v4).
//
// The kernel decides the directory; user space follows symlinks below it.
//
//   - A path the kernel itself named (KernelPath) is already absolute and fully
//     resolved, and no user-space walk could improve on it: it is the name of
//     the file the kernel opened, not of the name a process asked for. It is
//     taken as the resolved path as it stands.
//   - An absolute path is walked from the host root. The record's directory is
//     ignored for it.
//   - A relative path is joined to the directory openat_enter captured from the
//     kernel (the cwd for AT_FDCWD, otherwise the dirfd's file), and only when
//     that walk reached the namespace root. Truncated, unavailable or deleted
//     directories leave the path unresolved.
//   - A path the kernel flagged as truncated or unreadable is never resolved.
//   - The walk follows symlinks and ".." the way the kernel does, and rewrites
//     /proc/self to the actor.
//   - For a successful open the record carries the opened file's inode. The
//     resolved path must still name that inode; if it does not, or a component
//     no longer exists, the path changed after the syscall and is left
//     unresolved. A failed open opened nothing, so a missing tail is appended
//     lexically, except a tail containing "..", which is ambiguous.
//   - A path the probe could only read at syscall exit (PathLate) may have been
//     rewritten after the kernel read it. For a successful open it is resolved
//     only when the resolved file is the opened inode. A failed open opened
//     nothing, and its late name is treated like an entry-time one: both are
//     user-memory reads that a racing thread could falsify.
//
// A successful open normally carries the kernel's own name for
// the file (KernelPath), which security_file_open writes into the openat's
// record, and none of the walking below happens for it. The walk is the
// fallback for opens the kernel could not name: a host where that hook is not
// attached, a name longer than the path buffer, an O_PATH open.
//
// What remains: symlinks are still read after the syscall, so a failed open
// through a symlink that is swapped before enrichment reports the new target;
// and absolute paths are resolved in the daemon's mount namespace, not a chroot
// or a different namespace of the actor.

// ErrUnresolvable means enrichment could not establish a resolved path.
var ErrUnresolvable = errors.New("telemetry: path cannot be resolved")

const maxSymlinkHops = 40

// PathEnricher fills FilePayload.ResolvedPath.
type PathEnricher struct {
	// HostRoot is prefixed to every lookup. Empty means "/". Tests point it at
	// a temporary tree.
	HostRoot string
}

var _ Enricher = (*PathEnricher)(nil)

// Name identifies the enricher.
func (*PathEnricher) Name() string { return "path" }

// Enrich resolves the event's file path in place. On error it leaves the event
// as it found it.
func (p *PathEnricher) Enrich(_ context.Context, e *event.Event) error {
	if e == nil || e.File == nil || e.File.ResolvedPath != "" {
		return nil
	}
	f := e.File
	switch {
	case f.Truncated:
		return fmt.Errorf("%w: the kernel reported the path as truncated or unreadable", ErrUnresolvable)
	case f.Path == "":
		return fmt.Errorf("%w: the record carries no path", ErrUnresolvable)
	}

	if f.KernelPath {
		return kernelPath(f)
	}
	// What /dev/stderr and a shell's <(command) are. The kernel said that what
	// was opened is no file, and only root can redirect these names, so there is
	// nothing to look up: the process may be gone by now.
	if f.Pseudo {
		if own, ok := standardDescriptor(f.Path, e.Process.PID); ok {
			f.ResolvedPath = own
			return nil
		}
	}

	full := f.Path
	if !filepath.IsAbs(full) {
		if f.DirStatus != "complete" || !filepath.IsAbs(f.Dir) {
			status := f.DirStatus
			if status == "" {
				status = "not captured"
			}
			return fmt.Errorf("%w: relative path %q: base directory (%s) is %s", ErrUnresolvable, f.Path, f.DirSource, status)
		}
		full = f.Dir + "/" + f.Path
	}

	opened := e.Result.Succeeded && e.Result.ReturnCode >= 0 && isOpenKind(e.Capability)
	if f.PathLate && opened {
		return p.enrichLate(e, full)
	}

	// The kernel's directory is canonical, and these flags make it refuse a
	// symlink as the final component, so one name inside it is exact without
	// any lookup, even if both have since been removed.
	if !filepath.IsAbs(f.Path) && !strings.Contains(f.Path, "/") && noFinalSymlink(f.Flags) {
		f.ResolvedPath = filepath.Clean(full)
		return nil
	}

	w, err := p.walk(full, e.Process.PID, e.Process.TID)
	if err != nil {
		return err
	}

	if len(w.missing) > 0 {
		for _, c := range w.missing {
			if c == ".." {
				return fmt.Errorf("%w: %q: \"..\" after a component that no longer exists is ambiguous", ErrUnresolvable, full)
			}
		}
	}
	// A process opening its own descriptor again by some other name.
	if own, ok := ownDescriptor(w.resolved(), e.Process.PID); ok {
		if opened {
			if err := p.confirm(w.resolved(), f); err != nil {
				return err
			}
		}
		f.ResolvedPath = own
		return nil
	}
	if len(w.missing) > 0 {
		if opened && !finalNameIsExact(f.Flags, w, e.Process.PID) {
			return fmt.Errorf("%w: %q no longer exists; the path changed after the open", ErrUnresolvable, full)
		}
	} else if opened {
		if err := p.confirm(w.path, f); err != nil {
			return err
		}
	}
	f.ResolvedPath = w.resolved()
	return nil
}

// deletedSuffix is what the kernel appends to the name of a file that was
// unlinked while open. It is a rendering rather than a path and names nothing
// that can be matched.
const deletedSuffix = " (deleted)"

// kernelPath accepts the kernel's own name for an opened file as the resolved
// path, and refuses the two things that name is not: a relative or empty string
// (which the helper never produces for a real file, so it means the read
// failed) and the rendering of a file unlinked while open.
func kernelPath(f *event.FilePayload) error {
	switch {
	case !filepath.IsAbs(f.Path):
		return fmt.Errorf("%w: the kernel reported no path for this open", ErrUnresolvable)
	case strings.HasSuffix(f.Path, deletedSuffix):
		return fmt.Errorf("%w: %q names a file unlinked while open", ErrUnresolvable, f.Path)
	}
	f.ResolvedPath = filepath.Clean(f.Path)
	return nil
}

// enrichLate resolves a path a successful open had read at syscall exit. Only
// the inode the kernel opened can confirm it, so a missing inode, a missing
// component or a different inode leaves it unresolved.
func (p *PathEnricher) enrichLate(e *event.Event, full string) error {
	f := e.File
	if f.Inode == 0 {
		return fmt.Errorf("%w: %q was read after the syscall and no opened inode confirms it", ErrUnresolvable, f.Path)
	}
	w, err := p.walk(full, e.Process.PID, e.Process.TID)
	if err != nil {
		return err
	}
	if len(w.missing) > 0 {
		return fmt.Errorf("%w: %q was read after the syscall and no longer exists", ErrUnresolvable, full)
	}
	if err := p.confirm(w.path, f); err != nil {
		return err
	}
	f.ResolvedPath = w.path
	return nil
}

// confirm checks that path still names the file a successful open returned:
// the same inode on the same device. An open that reported no inode cannot be
// confirmed, and an inode number alone can be matched by a file created on
// another filesystem, which is why the device counts too.
func (p *PathEnricher) confirm(path string, f *event.FilePayload) error {
	if f.Inode == 0 {
		return fmt.Errorf("%w: %s: the open reported no inode to confirm the path with", ErrUnresolvable, path)
	}
	ino, dev, err := identityOf(p.host(path))
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrUnresolvable, path, err)
	}
	if ino != f.Inode {
		return fmt.Errorf("%w: %s is inode %d but the open returned inode %d; the path changed after the open",
			ErrUnresolvable, path, ino, f.Inode)
	}
	if f.Device != 0 && !sameDevice(dev, f.Device) {
		return fmt.Errorf("%w: %s is on device %#x but the open returned device %#x; the path changed after the open",
			ErrUnresolvable, path, dev, f.Device)
	}
	return nil
}

// procLinks are /proc/<pid> entries that are or contain magic links, which
// resolve somewhere else entirely and so cannot be named lexically.
var procLinks = map[string]bool{"root": true, "cwd": true, "exe": true, "fd": true, "task": true, "ns": true, "map_files": true}

// noFinalSymlink reports whether the open's flags made the kernel refuse a
// symlink as the last component.
func noFinalSymlink(flags int32) bool {
	return flags&oNofollow != 0 || flags&(oCreat|oExcl) == oCreat|oExcl
}

// finalNameIsExact reports whether a successful open whose last component no
// longer exists still named exactly that component when it ran. Only
// /proc/<pid>/<entry> of the actor itself qualifies: procfs resolved it to the
// actor and it disappeared when the actor exited, unless the entry is a magic
// link.
//
// O_NOFOLLOW and O_CREAT|O_EXCL do not qualify here. They stop the kernel
// following a symlink as the last component only; the directories before it
// were followed, and one of them can have been swapped after the open. The
// single name in a directory the kernel captured is handled before the walk.
func finalNameIsExact(_ int32, w walkResult, pid int32) bool {
	if pid <= 0 {
		return false
	}
	self := strconv.Itoa(int(pid))
	switch {
	case w.path == "/proc" && len(w.missing) == 2 && w.missing[0] == self:
		// The actor exited, taking /proc/<pid> with it.
		return !procLinks[w.missing[1]]
	case w.path == "/proc/"+self && len(w.missing) == 1:
		return !procLinks[w.missing[0]]
	}
	return false
}

// ownDescriptor recognises /proc/<pid>/fd/<n> of the acting process itself and
// returns it as /proc/self/fd/<n>. Nothing else resolves to a name under
// /proc/self, so an envelope can grant a process its own descriptors without
// granting it another process's.
func ownDescriptor(path string, pid int32) (string, bool) {
	rest, ok := strings.CutPrefix(path, "/proc/"+strconv.Itoa(int(pid))+"/fd/")
	if !ok || pid <= 0 {
		return "", false
	}
	if _, err := strconv.ParseUint(rest, 10, 31); err != nil {
		return "", false
	}
	return "/proc/self/fd/" + rest, true
}

// standardDescriptor recognises the names of a process's own descriptors that
// root alone can redirect, and returns the form ownDescriptor gives them.
func standardDescriptor(path string, pid int32) (string, bool) {
	own := "/proc/" + strconv.Itoa(int(pid)) + "/fd/"
	switch path {
	case "/dev/stdin":
		path = own + "0"
	case "/dev/stdout":
		path = own + "1"
	case "/dev/stderr":
		path = own + "2"
	default:
		for _, dir := range []string{"/dev/fd/", "/proc/self/fd/"} {
			if n, ok := strings.CutPrefix(path, dir); ok {
				path = own + n
				break
			}
		}
	}
	return ownDescriptor(path, pid)
}

// walkResult is a path resolved as far as the filesystem allows: path exists,
// and missing are the components after the first one that does not.
type walkResult struct {
	path    string
	missing []string
}

func (w walkResult) resolved() string {
	if len(w.missing) == 0 {
		return w.path
	}
	return filepath.Clean(filepath.Join(append([]string{w.path}, w.missing...)...))
}

// Resolve follows an absolute path to the file it names, as seen from the
// host root. A missing component ends the walk and the remainder is appended
// lexically, since a name that does not exist cannot be a symlink.
func (p *PathEnricher) Resolve(path string, pid, tid int32) (string, error) {
	w, err := p.walk(path, pid, tid)
	if err != nil {
		return "", err
	}
	return w.resolved(), nil
}

func (p *PathEnricher) walk(path string, pid, tid int32) (walkResult, error) {
	if !filepath.IsAbs(path) {
		return walkResult{}, fmt.Errorf("%w: %q is not absolute", ErrUnresolvable, path)
	}
	resolved := "/"
	rest := components(path)
	hops := 0

	for len(rest) > 0 {
		c := rest[0]
		rest = rest[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			resolved = filepath.Dir(resolved)
			continue
		}

		next := rewriteSelf(filepath.Join(resolved, c), pid, tid)
		fi, err := os.Lstat(p.host(next))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
				// next, not c: /proc/self has already been rewritten.
				missing := []string{filepath.Base(next)}
				for _, m := range rest {
					if m != "" && m != "." {
						missing = append(missing, m)
					}
				}
				return walkResult{path: filepath.Dir(next), missing: missing}, nil
			}
			return walkResult{}, fmt.Errorf("%w: %s: %v", ErrUnresolvable, next, err)
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			resolved = next
			continue
		}

		hops++
		if hops > maxSymlinkHops {
			return walkResult{}, fmt.Errorf("%w: too many symlinks in %q", ErrUnresolvable, path)
		}
		target, err := os.Readlink(p.host(next))
		if err != nil {
			return walkResult{}, fmt.Errorf("%w: readlink %s: %v", ErrUnresolvable, next, err)
		}
		if !filepath.IsAbs(target) {
			if strings.Contains(target, ":[") && strings.HasPrefix(next, "/proc/") {
				// A /proc fd link to a socket, pipe or anon inode. The proc path
				// is the most specific name there is. Anywhere else such a
				// target is an ordinary relative symlink and is followed.
				resolved = next
				continue
			}
			rest = append(components(target), rest...)
			continue
		}
		resolved = "/"
		rest = append(components(target), rest...)
	}
	return walkResult{path: resolved}, nil
}

func (p *PathEnricher) host(path string) string {
	if p.HostRoot == "" || p.HostRoot == "/" {
		return path
	}
	return filepath.Join(p.HostRoot, path)
}

func isOpenKind(k capability.Kind) bool {
	return k == capability.KindFileRead || k == capability.KindFileWrite || k == capability.KindFileCreate
}

func components(path string) []string {
	return strings.Split(strings.Trim(path, "/"), "/")
}

func rewriteSelf(path string, pid, tid int32) string {
	switch {
	case path == "/proc/self" && pid > 0:
		return "/proc/" + strconv.Itoa(int(pid))
	case path == "/proc/thread-self" && pid > 0 && tid > 0:
		return "/proc/" + strconv.Itoa(int(pid)) + "/task/" + strconv.Itoa(int(tid))
	}
	return path
}

// TargetEnricher names the program of a process another one reached into.
type TargetEnricher struct{ ProcRoot string }

var _ Enricher = (*TargetEnricher)(nil)

// Name identifies the enricher.
func (*TargetEnricher) Name() string { return "target" }

// Enrich fills Target.Executable. A program replaced or deleted since has no
// name to match, and is left out.
func (x *TargetEnricher) Enrich(_ context.Context, e *event.Event) error {
	if e == nil || e.Target == nil || e.Target.Executable != "" {
		return nil
	}
	root := x.ProcRoot
	if root == "" {
		root = "/proc"
	}
	exe, err := os.Readlink(filepath.Join(root, strconv.Itoa(int(e.Target.PID)), "exe"))
	if err != nil || !filepath.IsAbs(exe) || strings.HasSuffix(exe, deletedSuffix) {
		return fmt.Errorf("%w: program of pid %d", ErrUnresolvable, e.Target.PID)
	}
	e.Target.Executable = exe
	return nil
}

// ExecEnricher fills Process.Executable on exec records from /proc/<pid>/exe,
// falling back to resolving an absolute filename.
type ExecEnricher struct {
	Paths    *PathEnricher
	ProcRoot string
}

var _ Enricher = (*ExecEnricher)(nil)

// Name identifies the enricher.
func (*ExecEnricher) Name() string { return "exec" }

// Enrich resolves the executed image in place.
func (x *ExecEnricher) Enrich(_ context.Context, e *event.Event) error {
	if e == nil || e.Capability != capability.KindProcessExec || e.Process.Executable != "" {
		return nil
	}
	root := x.ProcRoot
	if root == "" {
		root = "/proc"
	}
	if exe, err := os.Readlink(filepath.Join(root, strconv.Itoa(int(e.Process.PID)), "exe")); err == nil &&
		filepath.IsAbs(exe) && !strings.HasSuffix(exe, " (deleted)") {
		e.Process.Executable = exe
		return nil
	}
	if e.Exec != nil && filepath.IsAbs(e.Exec.Filename) {
		paths := x.Paths
		if paths == nil {
			paths = &PathEnricher{}
		}
		resolved, err := paths.Resolve(e.Exec.Filename, e.Process.PID, e.Process.TID)
		if err != nil {
			return err
		}
		e.Process.Executable = resolved
		return nil
	}
	return fmt.Errorf("%w: executable of pid %d", ErrUnresolvable, e.Process.PID)
}
