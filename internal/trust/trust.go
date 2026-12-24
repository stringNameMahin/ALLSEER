// Package trust checks that a file the root daemon acts on can only have been
// written by root. Rules, sensitivity, configuration and the BPF object decide
// what is governed, so whoever can change one of them can switch it off.
package trust

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ErrUntrusted means somebody other than root can change the file, or replace
// it or a directory on the way to it.
var ErrUntrusted = errors.New("can be changed by someone other than root")

const maxLinks = 40

// Check follows path from the root directory and refuses it when any directory,
// symlink or file on the way is owned or writable by anyone but root or the
// calling user. A sticky directory such as /tmp may be writable: what others
// own in it is refused by its owner. A path whose last name does not exist yet
// passes when the directory it would be created in does.
func Check(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if err := vet("/"); err != nil {
		return err
	}
	cur, rest, links := "/", strings.Split(abs, "/"), 0
	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, name)
		if err := vet(next); err != nil {
			if errors.Is(err, fs.ErrNotExist) && len(rest) == 0 {
				return nil
			}
			return err
		}
		target, err := os.Readlink(next)
		if err != nil {
			cur = next
			continue
		}
		if links++; links > maxLinks {
			return fmt.Errorf("%s: too many symlinks", path)
		}
		if filepath.IsAbs(target) {
			cur = "/"
		}
		rest = append(strings.Split(target, "/"), rest...)
	}
	return nil
}

// vet checks one name without following it. The write bits of a symlink mean
// nothing, only its owner and its directory do. An ACL that lets a user write
// shows in the group bits.
func vet(name string) error {
	fi, err := os.Lstat(name)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: no ownership information", name)
	}
	if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s %w: it belongs to user %d", name, ErrUntrusted, st.Uid)
	}
	mode := fi.Mode()
	if mode&fs.ModeSymlink == 0 && mode.Perm()&0o022 != 0 && (!mode.IsDir() || mode&fs.ModeSticky == 0) {
		return fmt.Errorf("%s %w: its mode is %04o", name, ErrUntrusted, mode.Perm())
	}
	return nil
}
