//go:build windows

package detector

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modNtdll                      = windows.NewLazySystemDLL("ntdll.dll")
	procNtQueryInformationProcess = modNtdll.NewProc("NtQueryInformationProcess")

	modKernel32         = windows.NewLazySystemDLL("kernel32.dll")
	procIsWow64Process2 = modKernel32.NewProc("IsWow64Process2")
)

type processBasicInformation struct {
	Reserved1       uintptr
	PebBaseAddress  uintptr
	Reserved2       [2]uintptr
	UniqueProcessId uintptr
	Reserved3       uintptr
}

type unicodeString64 struct {
	Length        uint16
	MaximumLength uint16
	Reserved      uint32
	Buffer        uint64
}

const (
	pebOffsetProcessParameters = 0x20
	paramsOffsetCommandLine    = 0x70
	paramsOffsetEnvironment    = 0x80
	paramsOffsetEnvSize        = 0x3F0
	maxCmdLineBytes            = 64 * 1024
	maxEnvBlockBytes           = 2 * 1024 * 1024
)

func captureProcessSnapshot(ctx context.Context) (*procSnapshot, []string, error) {
	snapHandle, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, nil, err
	}
	defer windows.CloseHandle(snapHandle)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snapHandle, &pe); err != nil {
		return nil, nil, err
	}

	var list []rawProc
	for {
		if ctx != nil && ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		exeName := windows.UTF16ToString(pe.ExeFile[:])
		pid := int(pe.ProcessID)
		ppid := int(pe.ParentProcessID)

		rp := rawProc{
			PID:  pid,
			PPID: ppid,
			Name: exeName,
		}
		if pid <= 0 || enrichProcessWindows(&rp) {
			list = append(list, rp)
		}

		if err := windows.Process32Next(snapHandle, &pe); err != nil {
			if err == syscall.ERROR_NO_MORE_FILES {
				break
			}
			break
		}
	}

	return buildProcSnapshot(list), nil, nil
}

func isProcessHandleExited(h windows.Handle) bool {
	const stillActive = 259
	var exitCode uint32
	if err := windows.GetExitCodeProcess(h, &exitCode); err != nil {
		// 无法确认退出码时保守视为存活，避免漏检
		return false
	}
	return exitCode != stillActive
}

// enrichProcessWindows 读取进程完整路径、创建时间与 PEB 参数；
// 若已明确退出（GetExitCodeProcess != STILL_ACTIVE）则返回 false 以便过滤瞬时僵尸句柄条目。
func enrichProcessWindows(rp *rawProc) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, uint32(rp.PID))
	if err != nil {
		rp.VMReadDenied = true
		hLimited, limErr := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(rp.PID))
		if limErr != nil {
			// OpenProcess 拒绝访问等非成功情况保守不过滤，防止漏检
			return true
		}
		defer windows.CloseHandle(hLimited)
		if isProcessHandleExited(hLimited) {
			return false
		}
		rp.ExePath = queryFullImagePath(hLimited)
		rp.CreationTime = queryCreationTime(hLimited)
		return true
	}
	defer windows.CloseHandle(h)
	if isProcessHandleExited(h) {
		return false
	}

	rp.ExePath = queryFullImagePath(h)
	rp.CreationTime = queryCreationTime(h)
	if rp.ExePath != "" && rp.Name == "" {
		rp.Name = filepath.Base(rp.ExePath)
	}

	isWow64, ok := checkIsWow64(h)
	if !ok || isWow64 {
		rp.IsWow64 = isWow64
		return true
	}

	// 仅在 64 位进程上读取 x64 PEB 偏移
	if unsafe.Sizeof(uintptr(0)) != 8 {
		return true
	}

	cmd, env, pebErr := readX64PEB(h)
	if pebErr != nil {
		return true
	}
	rp.CommandLine = cmd
	rp.Env = env
	return true
}

func queryFullImagePath(h windows.Handle) string {
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

func queryCreationTime(h windows.Handle) int64 {
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return 0
	}
	return (int64(creation.HighDateTime) << 32) | int64(creation.LowDateTime)
}

func checkIsWow64(h windows.Handle) (bool, bool) {
	if err := procIsWow64Process2.Find(); err == nil {
		var procMachine, nativeMachine uint16
		r1, _, _ := procIsWow64Process2.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&procMachine)),
			uintptr(unsafe.Pointer(&nativeMachine)),
		)
		if r1 != 0 {
			// IMAGE_FILE_MACHINE_UNKNOWN == 0 表示非 WOW64 原生架构进程
			return procMachine != 0, true
		}
	}
	var wow64 bool
	if err := windows.IsWow64Process(h, &wow64); err != nil {
		return false, false
	}
	return wow64, true
}

func readX64PEB(h windows.Handle) (string, map[string]string, error) {
	var pbi processBasicInformation
	var retLen uint32
	status, _, _ := procNtQueryInformationProcess.Call(
		uintptr(h),
		0,
		uintptr(unsafe.Pointer(&pbi)),
		unsafe.Sizeof(pbi),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if status != 0 || pbi.PebBaseAddress == 0 {
		return "", nil, os.ErrPermission
	}

	var paramsPtr uint64
	if err := readRemoteUint64(h, pbi.PebBaseAddress+pebOffsetProcessParameters, &paramsPtr); err != nil || paramsPtr == 0 {
		return "", nil, err
	}

	var cmdUS unicodeString64
	if err := readRemoteStruct(h, uintptr(paramsPtr)+paramsOffsetCommandLine, unsafe.Pointer(&cmdUS), unsafe.Sizeof(cmdUS)); err == nil && cmdUS.Length > 0 && cmdUS.Buffer != 0 {
		readLen := min(int(cmdUS.Length), maxCmdLineBytes)
		buf := make([]byte, readLen)
		var n uintptr
		if err := windows.ReadProcessMemory(h, uintptr(cmdUS.Buffer), &buf[0], uintptr(readLen), &n); err == nil && n > 0 {
			cmd := decodeUTF16LE(buf[:n])
			return cmd, readRemoteEnv(h, uintptr(paramsPtr)), nil
		}
	}

	return "", readRemoteEnv(h, uintptr(paramsPtr)), nil
}

func readRemoteEnv(h windows.Handle, paramsPtr uintptr) map[string]string {
	var envPtr, envSize uint64
	if err := readRemoteUint64(h, paramsPtr+paramsOffsetEnvironment, &envPtr); err != nil || envPtr == 0 {
		return nil
	}
	_ = readRemoteUint64(h, paramsPtr+paramsOffsetEnvSize, &envSize)

	var raw []byte
	if envSize > 0 && envSize <= maxEnvBlockBytes {
		buf := make([]byte, envSize)
		var n uintptr
		if err := windows.ReadProcessMemory(h, uintptr(envPtr), &buf[0], uintptr(envSize), &n); err == nil && n > 0 {
			raw = buf[:n]
		}
	}

	if len(raw) == 0 {
		raw = readRemoteEnvViaVirtualQuery(h, uintptr(envPtr))
	}
	if len(raw) == 0 {
		return nil
	}
	return parseUTF16EnvBlock(raw)
}

func readRemoteEnvViaVirtualQuery(h windows.Handle, envPtr uintptr) []byte {
	var mbi windows.MemoryBasicInformation
	if err := windows.VirtualQueryEx(h, envPtr, &mbi, unsafe.Sizeof(mbi)); err != nil {
		return nil
	}
	if mbi.State != windows.MEM_COMMIT || mbi.Protect&(windows.PAGE_NOACCESS|windows.PAGE_GUARD) != 0 {
		return nil
	}
	regionEnd := mbi.BaseAddress + mbi.RegionSize
	if envPtr >= regionEnd {
		return nil
	}
	avail := min(int(regionEnd-envPtr), maxEnvBlockBytes)
	if avail <= 0 {
		return nil
	}

	const chunkSize = 4096
	out := make([]byte, 0, min(avail, 16384))
	for off := 0; off < avail; off += chunkSize {
		toRead := min(chunkSize, avail-off)
		buf := make([]byte, toRead)
		var n uintptr
		if err := windows.ReadProcessMemory(h, envPtr+uintptr(off), &buf[0], uintptr(toRead), &n); err != nil || n == 0 {
			break
		}
		out = append(out, buf[:n]...)
		if hasDoubleUTF16Null(out) {
			break
		}
	}
	return out
}

func hasDoubleUTF16Null(b []byte) bool {
	for i := 0; i+3 < len(b); i += 2 {
		if b[i] == 0 && b[i+1] == 0 && b[i+2] == 0 && b[i+3] == 0 {
			return true
		}
	}
	return false
}

func parseUTF16EnvBlock(raw []byte) map[string]string {
	env := make(map[string]string)
	start := 0
	for i := 0; i+1 < len(raw); i += 2 {
		u := binary.LittleEndian.Uint16(raw[i : i+2])
		if u != 0 {
			continue
		}
		if i == start {
			// 双 NUL 结束环境块
			break
		}
		entry := decodeUTF16Units(raw[start:i])
		start = i + 2
		if entry == "" || strings.HasPrefix(entry, "=") {
			continue
		}
		if eq := strings.IndexByte(entry, '='); eq > 0 {
			key := strings.ToUpper(entry[:eq])
			val := entry[eq+1:]
			env[key] = val
		}
	}
	return env
}

func decodeUTF16Units(b []byte) string {
	units := make([]uint16, len(b)/2)
	for i := 0; i < len(units); i++ {
		units[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return string(utf16.Decode(units))
}

func readRemoteUint64(h windows.Handle, addr uintptr, out *uint64) error {
	return readRemoteStruct(h, addr, unsafe.Pointer(out), 8)
}

func readRemoteStruct(h windows.Handle, addr uintptr, dst unsafe.Pointer, size uintptr) error {
	var n uintptr
	return windows.ReadProcessMemory(h, addr, (*byte)(dst), size, &n)
}
