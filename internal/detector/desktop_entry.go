package detector

import (
	"bufio"
	"errors"
	"io"
	"path"
	"strings"
)

const maxDesktopEntryBytes = 256 * 1024

// DesktopEntry 表示 Linux freedesktop.org .desktop 文件中 [Desktop Entry] 节的关键字段。
type DesktopEntry struct {
	Type      string
	Name      string
	Exec      string
	TryExec   string
	NoDisplay bool
	Hidden    bool
}

// ParseDesktopEntry 纯 Go 解析 Linux .desktop 文件（仅提取 [Desktop Entry] 主节）。
func ParseDesktopEntry(r io.Reader) (*DesktopEntry, error) {
	if r == nil {
		return nil, errors.New("nil desktop entry reader")
	}
	scanner := bufio.NewScanner(io.LimitReader(r, maxDesktopEntryBytes))
	var (
		entry        DesktopEntry
		inMain       bool
		foundSection bool
	)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.TrimSpace(line[1 : len(line)-1])
			if sec == "Desktop Entry" {
				inMain = true
				foundSection = true
			} else {
				inMain = false
			}
			continue
		}
		if !inMain {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		switch key {
		case "Type":
			entry.Type = val
		case "Name":
			entry.Name = val
		case "Exec":
			entry.Exec = val
		case "TryExec":
			entry.TryExec = val
		case "NoDisplay":
			entry.NoDisplay = strings.EqualFold(val, "true")
		case "Hidden":
			entry.Hidden = strings.EqualFold(val, "true")
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if !foundSection {
		return nil, errors.New("missing [Desktop Entry] section")
	}
	return &entry, nil
}

// ExtractDesktopExecBinary 从 .desktop Exec= 字段提取实际可执行文件路径/名称。
// 支持引号、反斜杠转义、env 命令及标准选项（-i/-0/-u/-C/-S/--...）、KEY=VAL 前缀与 %f/%F/%u/%U 占位符过滤。
func ExtractDesktopExecBinary(execLine string) string {
	tokens := splitDesktopExecTokens(execLine)
	seenFirst := false
	inEnv := false
	envOptsEnded := false
	for i := 0; i < len(tokens); i++ {
		tok := strings.TrimSpace(tokens[i])
		if tok == "" {
			continue
		}
		if !seenFirst {
			seenFirst = true
			normBase := path.Base(strings.ReplaceAll(tok, "\\", "/"))
			if normBase == "env" {
				inEnv = true
				continue
			}
		}
		if inEnv {
			if !envOptsEnded && tok == "--" {
				envOptsEnded = true
				continue
			}
			if !envOptsEnded && strings.HasPrefix(tok, "-") {
				if isEnvOptionTakingArg(tok) && i+1 < len(tokens) {
					i++
				}
				continue
			}
		}
		if isEnvAssignmentToken(tok) {
			continue
		}
		if strings.HasPrefix(tok, "%") {
			continue
		}
		return tok
	}
	return ""
}

func isEnvAssignmentToken(tok string) bool {
	if !strings.Contains(tok, "=") || strings.HasPrefix(tok, "/") || strings.HasPrefix(tok, ".") {
		return false
	}
	eq := strings.IndexByte(tok, '=')
	return eq > 0 && isSimpleEnvIdent(tok[:eq])
}

func isEnvOptionTakingArg(tok string) bool {
	switch tok {
	case "-u", "--unset", "-C", "--chdir":
		return true
	}
	// 短选项组合如 -iu <name> 或 -iC <dir>
	if len(tok) >= 2 && tok[0] == '-' && tok[1] != '-' {
		last := tok[len(tok)-1]
		return last == 'u' || last == 'C'
	}
	return false
}

func isSimpleEnvIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
		if !isAlphaNum || (i == 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func splitDesktopExecTokens(s string) []string {
	var tokens []string
	var cur strings.Builder
	var quote rune
	inToken := false
	escaped := false

	for _, r := range s {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			inToken = true
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			inToken = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			inToken = true
			continue
		}
		if r == '"' || r == '\'' {
			quote = r
			inToken = true
			continue
		}
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		cur.WriteRune(r)
		inToken = true
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens
}
