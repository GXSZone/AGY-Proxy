package launcher

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const RuntimeFileName = "runtime.json"

// RuntimeState 记录由 agy-proxy serve 维护的活跃本地监听端口与 Profile 专属端口映射。
type RuntimeState struct {
	PID              int               `json:"pid"`
	ListenAddr       string            `json:"listen_addr"`
	WebUIAddr        string            `json:"webui_addr,omitempty"`
	ProfileListeners map[string]string `json:"profile_listeners,omitempty"`
	UpdatedAt        string            `json:"updated_at,omitempty"`
}

func RuntimePath(configDir string) string {
	return filepath.Join(configDir, RuntimeFileName)
}

func LoadRuntimeState(configDir string) (*RuntimeState, error) {
	p := RuntimePath(configDir)
	mu := lockForPath(p)
	mu.RLock()
	defer mu.RUnlock()

	raw, err := readFileShared(p)
	if err != nil {
		return nil, err
	}
	clean := stripUTF8BOM(raw)
	var st RuntimeState
	if err := json.Unmarshal(clean, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// LoadActiveRuntimeState 读取并校验进程仍在运行中的 RuntimeState；独立对全局监听与各个 ProfileListeners 验活，仅当 PID 已死或两者皆空时返回 nil。
func LoadActiveRuntimeState(configDir string) (*RuntimeState, error) {
	st, err := LoadRuntimeState(configDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if st.PID > 0 && !isPIDAlive(st.PID) {
		return nil, nil
	}

	st.ListenAddr = strings.TrimSpace(st.ListenAddr)
	if st.ListenAddr != "" && !isTCPAlive(st.ListenAddr, 300*time.Millisecond) {
		st.ListenAddr = ""
	}

	if len(st.ProfileListeners) > 0 {
		alive := make(map[string]string, len(st.ProfileListeners))
		for k, addr := range st.ProfileListeners {
			addr = strings.TrimSpace(addr)
			if addr != "" && isTCPAlive(addr, 300*time.Millisecond) {
				alive[k] = addr
			}
		}
		if len(alive) > 0 {
			st.ProfileListeners = alive
		} else {
			st.ProfileListeners = nil
		}
	}

	if st.ListenAddr == "" && len(st.ProfileListeners) == 0 {
		return nil, nil
	}
	return st, nil
}

func lookupProfileListener(listeners map[string]string, profileID string) (string, bool) {
	if len(listeners) == 0 {
		return "", false
	}
	if addr, ok := listeners[profileID]; ok {
		return addr, true
	}
	for k, addr := range listeners {
		if strings.EqualFold(k, profileID) {
			return addr, true
		}
	}
	return "", false
}

func SaveRuntimeState(configDir string, st *RuntimeState) error {
	if st == nil {
		return errors.New("runtime state is nil")
	}
	cp := *st
	if cp.UpdatedAt == "" {
		cp.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if len(st.ProfileListeners) > 0 {
		cp.ProfileListeners = make(map[string]string, len(st.ProfileListeners))
		for k, v := range st.ProfileListeners {
			cp.ProfileListeners[k] = v
		}
	}
	data, err := json.MarshalIndent(&cp, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	p := RuntimePath(configDir)
	mu := lockForPath(p)
	mu.Lock()
	defer mu.Unlock()
	return writeFileAtomic(p, data, 0o600)
}

// ClearRuntimeState 仅当 runtime.json 不存在或归属当前 PID 时执行清理。
func ClearRuntimeState(configDir string) error {
	p := RuntimePath(configDir)
	mu := lockForPath(p)
	mu.Lock()
	defer mu.Unlock()

	raw, err := readFileShared(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var st RuntimeState
	if json.Unmarshal(stripUTF8BOM(raw), &st) == nil {
		if st.PID > 0 && st.PID != os.Getpid() && isPIDAlive(st.PID) {
			return nil
		}
	}
	err = os.Remove(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func isTCPAlive(addr string, timeout time.Duration) bool {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return false
	}
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
