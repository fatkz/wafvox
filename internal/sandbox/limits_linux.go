//go:build linux

package sandbox

import (
	"errors"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

const (
	prctlSetDumpable   = 4
	prctlSetNoNewPrivs = 38
)

func applyLimits(memory, cpu uint64) error {
	base, err := addressSpace()
	if err != nil {
		return err
	}
	dieOnCPULimit()
	if _, _, errno := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prctlSetNoNewPrivs, 1, 0); errno != 0 {
		runtime.LockOSThread()
		if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prctlSetNoNewPrivs, 1, 0); errno != 0 {
			return errno
		}
	}
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prctlSetDumpable, 0, 0); errno != 0 {
		return errno
	}
	limits := []struct {
		resource int
		value    uint64
	}{
		{syscall.RLIMIT_CORE, 0},
		{syscall.RLIMIT_FSIZE, 0},
		{syscall.RLIMIT_CPU, cpu},
		{syscall.RLIMIT_AS, base + memory},
		{syscall.RLIMIT_NOFILE, 0},
	}
	for _, limit := range limits {
		if err := syscall.Setrlimit(limit.resource, &syscall.Rlimit{Cur: limit.value, Max: limit.value}); err != nil {
			return err
		}
	}
	return nil
}

func addressSpace() (uint64, error) {
	content, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(content))
	if len(fields) == 0 {
		return 0, errors.New("sandbox: address space size is not readable")
	}
	pages, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0, err
	}
	return pages * uint64(os.Getpagesize()), nil
}
