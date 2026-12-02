package i18n

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

//go:embed builtin_dict.json
var builtinDictJSON []byte

// BuiltinDict 返回内置常用界面简体中文词典的副本。
func BuiltinDict() map[string]string {
	var m map[string]string
	if err := json.Unmarshal(builtinDictJSON, &m); err != nil {
		return map[string]string{}
	}
	return m
}

// LoadCustomDict 加载用户自定义 JSON 词典（map[string]string）。
// 若 path 为空返回空 map；若文件不存在或 JSON 非法返回可读 error。
func LoadCustomDict(path string) (map[string]string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return map[string]string{}, nil
	}
	raw, err := readFileShared(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("custom dictionary not found: %s", path)
		}
		return nil, fmt.Errorf("read custom dictionary %s: %w", path, err)
	}
	clean := stripUTF8BOM(raw)
	if len(strings.TrimSpace(string(clean))) == 0 {
		return map[string]string{}, nil
	}
	var m map[string]string
	if err := json.Unmarshal(clean, &m); err != nil {
		return nil, fmt.Errorf("parse custom dictionary %s: %w", path, err)
	}
	if m == nil {
		m = map[string]string{}
	}
	return m, nil
}

// MergeDict 将自定义词典合并覆盖到内置词典之上（忽略空键/空值）。
func MergeDict(custom map[string]string) map[string]string {
	merged := BuiltinDict()
	for k, v := range custom {
		tk := strings.TrimSpace(k)
		tv := strings.TrimSpace(v)
		if tk == "" || tv == "" {
			continue
		}
		merged[tk] = tv
	}
	return merged
}
