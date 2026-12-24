//go:build linux

package telemetry

import (
	"errors"
	"os"
	"syscall"
)

// Open flags, from the build target's own values: O_NOFOLLOW differs between
// amd64 and arm64.
const (
	oCreat    = syscall.O_CREAT
	oExcl     = syscall.O_EXCL
	oNofollow = syscall.O_NOFOLLOW
)

func inodeOf(path string) (uint64, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("no inode")
	}
	return st.Ino, nil
}

// identityOf returns the inode and device a stat of path reports, following
// symlinks the way the open did.
func identityOf(path string) (ino, dev uint64, err error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("no inode")
	}
	return st.Ino, uint64(st.Dev), nil
}

// sameDevice compares a stat device number with the kernel's own encoding the
// probes record (a superblock's s_dev: major in the top 12 bits, minor in the
// low 20). stat encodes the same pair differently.
func sameDevice(statDev, kernelDev uint64) bool {
	major := ((statDev >> 8) & 0xfff) | ((statDev >> 32) &^ 0xfff)
	minor := (statDev & 0xff) | ((statDev >> 12) &^ 0xff)
	return major == kernelDev>>20 && minor == kernelDev&0xfffff
}
