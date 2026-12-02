//go:build windows

package launcher

import (
	"encoding/binary"
	"os"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modNtdll                      = windows.NewLazySystemDLL("ntdll.dll")
	procNtQueryInformationProcess = modNtdll.NewProc("NtQueryInformationProcess")
	modKernel32                   = windows.NewLazySystemDLL("kernel32.dll")
	procIsWow64Process2           = modKernel32.NewProc("IsWow64Process2")
)

type procBasicInfo struct {
	Reserved1       uintptr
	PebBaseAddress  uintptr
	Reserved2       [2]uintptr
	UniqueProcessId uintptr
	Reserved3       uintptr
}

const (
	pebOffsetProcParams   = 0x20
	paramsOffsetEnv       = 0x80
	paramsOffsetEnvSize   = 0x3F0
	maxProcessEnvBlockLen = 2 * 1024 * 1024
)

// readProcessEnvReadOnly 只读读取指定 64 位同架构 Windows 进程的 PEB 环境变量块（键统一大写）。
// 若目标进程不可读或为 WOW64 进程，返回 nil, false。
func readProcessEnvReadOnly(pid int) (map[string]string, bool) {
	if pid <= 0 || unsafe.Sizeof(uintptr(0)) != 8 {
		return nil, false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
	if err != nil {
		return nil, false
	}
	defer windows.CloseHandle(h)

	if isWow64Process(h) {
		return nil, false
	}

	var pbi procBasicInfo
	var retLen uint32
	status, _, _ := procNtQueryInformationProcess.Call(
		uintptr(h),
		0,
		uintptr(unsafe.Pointer(&pbi)),
		unsafe.Sizeof(pbi),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if status != 0 || pbi.PebBaseAddress == 0 {
		return nil, false
	}

	var paramsPtr uint64
	if err := readRemoteU64(h, pbi.PebBaseAddress+pebOffsetProcParams, &paramsPtr); err != nil || paramsPtr == 0 {
		return nil, false
	}

	var envPtr, envSize uint64
	if err := readRemoteU64(h, uintptr(paramsPtr)+paramsOffsetEnv, &envPtr); err != nil || envPtr == 0 {
		return nil, false
	}
	_ = readRemoteU64(h, uintptr(paramsPtr)+paramsOffsetEnvSize, &envSize)

	var raw []byte
	if envSize > 0 && envSize <= maxProcessEnvBlockLen {
		buf := make([]byte, envSize)
		var n uintptr
		if err := windows.ReadProcessMemory(h, uintptr(envPtr), &buf[0], uintptr(envSize), &n); err == nil && n > 0 {
			raw = buf[:n]
		}
	}
	if len(raw) == 0 {
		raw = readRemoteEnvMemory(h, uintptr(envPtr))
	}
	if len(raw) == 0 {
		return nil, false
	}
	return parseUTF16Env(raw), true
}

func isWow64Process(h windows.Handle) bool {
	if err := procIsWow64Process2.Find(); err == nil {
		var procMachine, nativeMachine uint16
		r1, _, _ := procIsWow64Process2.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&procMachine)),
			uintptr(unsafe.Pointer(&nativeMachine)),
		)
		if r1 != 0 {
			return procMachine != 0
		}
	}
	var wow64 bool
	if err := windows.IsWow64Process(h, &wow64); err != nil {
		return false
	}
	return wow64
}

func readRemoteU64(h windows.Handle, addr uintptr, out *uint64) error {
	var n uintptr
	err := windows.ReadProcessMemory(h, addr, (*byte)(unsafe.Pointer(out)), 8, &n)
	if err != nil {
		return err
	}
	if n != 8 {
		return os.ErrInvalid
	}
	return nil
}

func readRemoteEnvMemory(h windows.Handle, envPtr uintptr) []byte {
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
	avail := int(regionEnd - envPtr)
	if avail > maxProcessEnvBlockLen {
		avail = maxProcessEnvBlockLen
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
		if hasDoubleNullUTF16(out) {
			break
		}
	}
	return out
}

func hasDoubleNullUTF16(b []byte) bool {
	for i := 0; i+3 < len(b); i += 2 {
		if b[i] == 0 && b[i+1] == 0 && b[i+2] == 0 && b[i+3] == 0 {
			return true
		}
	}
	return false
}

func parseUTF16Env(raw []byte) map[string]string {
	env := make(map[string]string)
	start := 0
	for i := 0; i+1 < len(raw); i += 2 {
		u := binary.LittleEndian.Uint16(raw[i : i+2])
		if u != 0 {
			continue
		}
		if i == start {
			break
		}
		entry := decodeUTF16(raw[start:i])
		start = i + 2
		if entry == "" || strings.HasPrefix(entry, "=") {
			continue
		}
		if eq := strings.IndexByte(entry, '='); eq > 0 {
			key := strings.ToUpper(entry[:eq])
			env[key] = entry[eq+1:]
		}
	}
	return env
}

func decodeUTF16(b []byte) string {
	units := make([]uint16, len(b)/2)
	for i := 0; i < len(units); i++ {
		units[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return string(utf16.Decode(units))
}
