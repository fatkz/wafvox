//go:build linux || darwin

package sandbox

import (
	"os"
	"os/signal"
	"syscall"
)

func dieOnCPULimit() {
	exceeded := make(chan os.Signal, 1)
	signal.Notify(exceeded, syscall.SIGXCPU)
	go func() {
		<-exceeded
		syscall.Kill(syscall.Getpid(), syscall.SIGKILL)
	}()
}
