package diag

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
)

func isSystemProxySource(src string) bool {
	switch src {
	case "windows_system_proxy", "macos_system_proxy", "linux_system_proxy":
		return true
	default:
		return false
	}
}

func deduplicateProxyCandidates(items []UpstreamCandidate) []UpstreamCandidate {
	if len(items) == 0 {
		return make([]UpstreamCandidate, 0)
	}
	out := make([]UpstreamCandidate, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, c := range items {
		key := fmt.Sprintf("%s:%d:%s:%s", strings.ToLower(c.Host), c.Port, c.Type, c.Source)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, c)
	}
	return out
}

// parseScutilProxyOutput 解析 macOS `scutil --proxy` 输出。
func parseScutilProxyOutput(r io.Reader) []UpstreamCandidate {
	out := make([]UpstreamCandidate, 0)
	if r == nil {
		return out
	}

	kv := make(map[string]string)
	scanner := bufio.NewScanner(io.LimitReader(r, 256*1024))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "<") || strings.HasPrefix(line, "}") {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:colon])
		val := strings.TrimSpace(line[colon+1:])
		if key != "" && val != "" {
			kv[key] = val
		}
	}

	addFromFields := func(enableKey, hostKey, portKey, typ string) {
		if strings.TrimSpace(kv[enableKey]) != "1" {
			return
		}
		host := strings.Trim(strings.TrimSpace(kv[hostKey]), "[]")
		if host == "" {
			return
		}
		port, err := strconv.Atoi(strings.TrimSpace(kv[portKey]))
		if err != nil || port < 1 || port > 65535 {
			return
		}
		out = append(out, UpstreamCandidate{
			Type:   typ,
			Host:   host,
			Port:   port,
			Source: "macos_system_proxy",
		})
	}

	addFromFields("HTTPEnable", "HTTPProxy", "HTTPPort", "http")
	addFromFields("HTTPSEnable", "HTTPSProxy", "HTTPSPort", "http")
	addFromFields("SOCKSEnable", "SOCKSProxy", "SOCKSPort", "socks5")
	return deduplicateProxyCandidates(out)
}

// parseLinuxEnvProxyVars 从环境变量列表中解析代理变量（忽略 NO_PROXY）。
func parseLinuxEnvProxyVars(environ []string) []UpstreamCandidate {
	out := make([]UpstreamCandidate, 0)
	for _, entry := range environ {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(entry[:eq]))
		val := strings.TrimSpace(entry[eq+1:])
		if val == "" {
			continue
		}

		var defaultType string
		switch key {
		case "HTTP_PROXY", "HTTPS_PROXY":
			defaultType = "http"
		case "ALL_PROXY":
			defaultType = ""
		default:
			continue
		}

		cand, ok := parseSingleProxyURLOrHostPort(val, defaultType, "linux_system_proxy")
		if ok {
			out = append(out, cand)
		}
	}
	return deduplicateProxyCandidates(out)
}

func parseSingleProxyURLOrHostPort(raw, defaultType, source string) (UpstreamCandidate, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return UpstreamCandidate{}, false
	}

	typ := defaultType
	hostPort := raw
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return UpstreamCandidate{}, false
		}
		if schemeType := normalizeSchemeToProxyType(u.Scheme); schemeType != "" {
			typ = schemeType
		}
		hostPort = u.Host
	}

	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return UpstreamCandidate{}, false
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return UpstreamCandidate{}, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return UpstreamCandidate{}, false
	}
	return UpstreamCandidate{
		Type:   typ,
		Host:   host,
		Port:   port,
		Source: source,
	}, true
}

func normalizeGSettingsValue(raw string) string {
	s := strings.TrimSpace(raw)
	for _, prefix := range []string{"@s ", "@u ", "uint32 ", "int32 "} {
		if strings.HasPrefix(s, prefix) {
			s = strings.TrimSpace(strings.TrimPrefix(s, prefix))
			break
		}
	}
	if len(s) >= 2 && ((s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"')) {
		s = s[1 : len(s)-1]
	}
	return strings.TrimSpace(s)
}

// parseGSettingsProxy 解析 GNOME gsettings 系统代理配置。
func parseGSettingsProxy(mode, httpHost, httpPort, httpsHost, httpsPort, socksHost, socksPort string) []UpstreamCandidate {
	if !strings.EqualFold(normalizeGSettingsValue(mode), "manual") {
		return make([]UpstreamCandidate, 0)
	}

	out := make([]UpstreamCandidate, 0, 3)
	addPair := func(rawHost, rawPort, typ string) {
		host := strings.Trim(normalizeGSettingsValue(rawHost), "[]")
		if host == "" {
			return
		}
		portStr := normalizeGSettingsValue(rawPort)
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return
		}
		out = append(out, UpstreamCandidate{
			Type:   typ,
			Host:   host,
			Port:   port,
			Source: "linux_system_proxy",
		})
	}

	addPair(httpHost, httpPort, "http")
	addPair(httpsHost, httpsPort, "http")
	addPair(socksHost, socksPort, "socks5")
	return deduplicateProxyCandidates(out)
}
