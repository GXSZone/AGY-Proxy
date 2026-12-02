//go:build windows

package accountauth

import (
	"context"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winCredTypeGeneric uint32 = 1
	winCredTarget             = "gemini:antigravity"
)

var (
	advapi32DLL   = windows.NewLazySystemDLL("advapi32.dll")
	procCredReadW = advapi32DLL.NewProc("CredReadW")
	procCredFree  = advapi32DLL.NewProc("CredFree")
)

type winCredentialW struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

// probeOSSystemCredentialAvailable 以只读方式检测 Windows 凭据管理器中是否存在目标凭据。
func probeOSSystemCredentialAvailable(_ context.Context) (available bool, previewEmail string, note string) {
	raw, ok, n, err := readOSSystemCredential(context.Background())
	if len(raw) > 0 {
		defer clear(raw)
	}
	if err != nil || !ok {
		return false, "", n
	}
	if tf, parseErr := parseAnySandboxCredentialBytes(raw); parseErr == nil && tf != nil {
		if email, eErr := DecodeIDTokenEmail(tf.IDToken); eErr == nil {
			previewEmail = email
		}
	}
	return true, previewEmail, "100% 只读提取 Windows 凭据管理器（gemini:antigravity）至新沙盒，绝不覆盖宿主凭据"
}

// readOSSystemCredential 单次只读读取 Windows 凭据管理器中的 gemini:antigravity 通用凭据。
func readOSSystemCredential(_ context.Context) (raw []byte, available bool, note string, err error) {
	targetPtr, err := windows.UTF16PtrFromString(winCredTarget)
	if err != nil {
		return nil, false, "", err
	}
	var credPtr *winCredentialW
	r1, _, callErr := procCredReadW.Call(
		uintptr(unsafe.Pointer(targetPtr)),
		uintptr(winCredTypeGeneric),
		0,
		uintptr(unsafe.Pointer(&credPtr)),
	)
	if r1 == 0 || credPtr == nil {
		if errors.Is(callErr, windows.ERROR_NOT_FOUND) {
			return nil, false, "未在 Windows 凭据管理器中发现 gemini:antigravity", nil
		}
		return nil, false, "无法读取 Windows 凭据管理器", fmt.Errorf("CredReadW failed: %w", callErr)
	}
	defer func() {
		_, _, _ = procCredFree.Call(uintptr(unsafe.Pointer(credPtr)))
	}()

	if credPtr.CredentialBlobSize == 0 || credPtr.CredentialBlob == nil {
		return nil, false, "凭据内容为空", nil
	}
	src := unsafe.Slice(credPtr.CredentialBlob, credPtr.CredentialBlobSize)
	out := make([]byte, len(src))
	copy(out, src)
	return out, true, "Windows Credential Manager (只读)", nil
}
