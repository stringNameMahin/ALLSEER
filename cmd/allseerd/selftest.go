package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/stringNameMahin/ALLSEER/internal/daemon"
)

// selfTestArg makes allseerd run as the startup self-test's process instead of
// as the daemon. Not a flag: it is the first argument, checked before flag
// parsing, so no configuration can turn the daemon into it by accident.
const selfTestArg = "__allseer_selftest_open"

// Exit codes of the self-test process. The daemon reads the record, not these;
// they exist so a failure is legible in a process listing or a log.
const (
	selfTestOK         = 0
	selfTestBadArgs    = 2
	selfTestGateClosed = 3
	selfTestOpened     = 4
	selfTestStepFailed = 5
)

// selfTestExit in place of the path makes the process exit at once. The
// self-test process executes itself with it as its last step.
const selfTestExit = "exit"

// selfTestChild waits on the gate, then opens path once and takes the steps
// that prove the other probes. The daemon moves it
// into the self-test cgroup and tracks that cgroup before releasing the gate,
// so the open is the first thing it does that telemetry can see. path never
// exists; an open that succeeds means the self-test picked a name it should
// not have, and is reported as such rather than treated as a pass.
func selfTestChild(args []string) int {
	if len(args) != 1 {
		return selfTestBadArgs
	}
	if args[0] == selfTestExit {
		return selfTestOK
	}
	gate := os.NewFile(3, "gate")
	var b [1]byte
	n, _ := gate.Read(b[:])
	_ = gate.Close()
	if n != 1 || b[0] != 'g' {
		return selfTestGateClosed
	}
	fd, err := syscall.Open(args[0], syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err == nil {
		_ = syscall.Close(fd)
		return selfTestOpened
	}
	if err := selfTestSteps(); err != nil {
		return selfTestStepFailed
	}
	return selfTestOK
}

// selfTestSteps performs one operation for each of the other probes the
// self-test proves, ending with an exec that does not return.
//
// The pauses let the smallest ring a configuration allows empty in between: a
// record lost to a full ring would read as a probe that does not work.
func selfTestSteps() error {
	const pause = 5 * time.Millisecond
	time.Sleep(pause)
	fd, err := syscall.Open(daemon.SelfTestDir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	_ = syscall.Close(fd)
	time.Sleep(pause)
	s, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	to := &syscall.SockaddrInet4{Port: daemon.SelfTestPort, Addr: netip.MustParseAddr(daemon.SelfTestAddr).As4()}
	if err := syscall.Connect(s, to); err != nil {
		return err
	}
	_ = syscall.Close(s)
	time.Sleep(pause)
	return syscall.Exec("/proc/self/exe", []string{"allseerd", selfTestArg, selfTestExit}, nil)
}

// selfTestProber starts this binary as the self-test process, held on a gate
// until the daemon calls release. The launch order is the shim's: start,
// adopt into the cgroup, attach telemetry, release.
func selfTestProber(ctx context.Context, path string) (int, func() error, func() error, error) {
	self, err := os.Executable()
	if err != nil {
		return 0, nil, nil, fmt.Errorf("locating allseerd: %w", err)
	}
	gateR, gateW, err := os.Pipe()
	if err != nil {
		return 0, nil, nil, err
	}
	cmd := exec.CommandContext(ctx, self, selfTestArg, path)
	cmd.ExtraFiles = []*os.File{gateR}
	if err := cmd.Start(); err != nil {
		_ = gateR.Close()
		_ = gateW.Close()
		return 0, nil, nil, fmt.Errorf("starting the self-test process: %w", err)
	}
	_ = gateR.Close()

	release := func() error {
		_, err := gateW.Write([]byte{'g'})
		_ = gateW.Close()
		return err
	}
	wait := func() error {
		// Closing the gate unreleased makes the process read EOF and exit
		// without opening anything.
		_ = gateW.Close()
		err := cmd.Wait()
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == selfTestOpened {
			return fmt.Errorf("the self-test path %s exists", path)
		}
		return err
	}
	return cmd.Process.Pid, release, wait, nil
}
