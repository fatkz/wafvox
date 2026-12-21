//go:build darwin

package sandbox

import "syscall"

func applyLimits(memory, cpu uint64) error {
	dieOnCPULimit()
	limits := []struct {
		resource int
		value    uint64
	}{
		{syscall.RLIMIT_CORE, 0},
		{syscall.RLIMIT_FSIZE, 0},
		{syscall.RLIMIT_CPU, cpu},
		{syscall.RLIMIT_NOFILE, 0},
	}
	for _, limit := range limits {
		if err := syscall.Setrlimit(limit.resource, &syscall.Rlimit{Cur: limit.value, Max: limit.value}); err != nil {
			return err
		}
	}
	return nil
}
