//go:build windows

package launcher

import "syscall"

func sysProcAttrWithCmdLine(cmdLine string) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		CmdLine: cmdLine,
	}
}
