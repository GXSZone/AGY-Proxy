//go:build linux

package diag

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"time"
)

// readSystemProxySettingsOS 以纯只读方式读取 Linux 进程代理环境变量与 GNOME gsettings 代理配置。
func readSystemProxySettingsOS(ctx context.Context) ([]UpstreamCandidate, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	out := parseLinuxEnvProxyVars(os.Environ())

	if gsettingsPath, err := exec.LookPath("gsettings"); err == nil && gsettingsPath != "" {
		subCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		defer cancel()

		readGS := func(schema, key string) string {
			if subCtx.Err() != nil {
				return ""
			}
			b, err := exec.CommandContext(subCtx, gsettingsPath, "get", schema, key).Output()
			if err != nil {
				return ""
			}
			return strings.TrimSpace(string(b))
		}

		mode := readGS("org.gnome.system.proxy", "mode")
		if strings.EqualFold(normalizeGSettingsValue(mode), "manual") {
			httpHost := readGS("org.gnome.system.proxy.http", "host")
			httpPort := readGS("org.gnome.system.proxy.http", "port")
			httpsHost := readGS("org.gnome.system.proxy.https", "host")
			httpsPort := readGS("org.gnome.system.proxy.https", "port")
			socksHost := readGS("org.gnome.system.proxy.socks", "host")
			socksPort := readGS("org.gnome.system.proxy.socks", "port")
			gsCands := parseGSettingsProxy(mode, httpHost, httpPort, httpsHost, httpsPort, socksHost, socksPort)
			out = append(out, gsCands...)
		}
	}

	return deduplicateProxyCandidates(out), nil
}
