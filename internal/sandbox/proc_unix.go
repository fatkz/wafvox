//go:build unix

package sandbox

import "syscall"

const supported = true

func isolation() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

func killGroup(pid int) {
	syscall.Kill(-pid, syscall.SIGKILL)
}
