//go:build !linux

package telemetry

import "errors"

func inodeOf(string) (uint64, error) { return 0, errors.New("inodes are only read on Linux") }

func identityOf(string) (uint64, uint64, error) {
	return 0, 0, errors.New("inodes are only read on Linux")
}

func sameDevice(a, b uint64) bool { return a == b }

// Bits no record carries off Linux, so the exactness rules never fire there.
const (
	oCreat    = 1 << 28
	oExcl     = 1 << 29
	oNofollow = 1 << 30
)
