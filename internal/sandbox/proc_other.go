//go:build !unix

package sandbox

import "syscall"

const supported = false

func isolation() *syscall.SysProcAttr {
	return nil
}

func killGroup(pid int) {
}
