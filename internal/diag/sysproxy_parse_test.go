package diag

import (
	"reflect"
	"strings"
	"testing"
)

func TestIsSystemProxySource(t *testing.T) {
	for _, s := range []string{"windows_system_proxy", "macos_system_proxy", "linux_system_proxy"} {
		if !isSystemProxySource(s) {
			t.Fatalf("expected isSystemProxySource(%q)=true", s)
		}
	}
	for _, s := range []string{"local_port_scan", "", "other"} {
		if isSystemProxySource(s) {
			t.Fatalf("expected isSystemProxySource(%q)=false", s)
		}
	}
}

func TestParseScutilProxyOutput(t *testing.T) {
	raw := `<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : 169.254/16
  }
  FTPPassive : 1
  HTTPEnable : 1
  HTTPPort : 18080
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 18080
  HTTPSProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 18081
  SOCKSProxy : [::1]
}
`
	got := parseScutilProxyOutput(strings.NewReader(raw))
	want := []UpstreamCandidate{
		{Type: "http", Host: "127.0.0.1", Port: 18080, Source: "macos_system_proxy"},
		{Type: "socks5", Host: "::1", Port: 18081, Source: "macos_system_proxy"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseScutilProxyOutput got=%+v, want=%+v", got, want)
	}

	disabled := `<dictionary> {
  HTTPEnable : 0
  HTTPPort : 18080
  HTTPProxy : 127.0.0.1
  SOCKSEnable : 1
  SOCKSPort : 70000
  SOCKSProxy : 127.0.0.1
}
`
	gotDisabled := parseScutilProxyOutput(strings.NewReader(disabled))
	if len(gotDisabled) != 0 {
		t.Fatalf("expected empty for disabled/invalid port scutil output, got %+v", gotDisabled)
	}
}

func TestParseLinuxEnvProxyVars(t *testing.T) {
	environ := []string{
		"NO_PROXY=localhost,127.0.0.1:18080",
		"no_proxy=::1",
		"HTTP_PROXY=http://user:pass@127.0.0.1:18082",
		"https_proxy=127.0.0.1:18082",
		"ALL_PROXY=socks5h://[::1]:18083",
		"BAD_PROXY=http://127.0.0.1:18084",
		"HTTP_PROXY_INVALID=not-a-url",
	}
	got := parseLinuxEnvProxyVars(environ)
	want := []UpstreamCandidate{
		{Type: "http", Host: "127.0.0.1", Port: 18082, Source: "linux_system_proxy"},
		{Type: "socks5", Host: "::1", Port: 18083, Source: "linux_system_proxy"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseLinuxEnvProxyVars got=%+v, want=%+v", got, want)
	}

	// ALL_PROXY 为纯 host:port 时 Type 为空待后续嗅探，不忽略有效地址
	gotPlainAll := parseLinuxEnvProxyVars([]string{"all_proxy=127.0.0.1:18085"})
	wantPlainAll := []UpstreamCandidate{
		{Type: "", Host: "127.0.0.1", Port: 18085, Source: "linux_system_proxy"},
	}
	if !reflect.DeepEqual(gotPlainAll, wantPlainAll) {
		t.Fatalf("plain all_proxy got=%+v, want=%+v", gotPlainAll, wantPlainAll)
	}
}

func TestParseGSettingsProxy(t *testing.T) {
	gotManual := parseGSettingsProxy(
		"'manual'",
		"'127.0.0.1'", "18090",
		"@s '127.0.0.1'", "uint32 18090",
		"'::1'", "18091",
	)
	wantManual := []UpstreamCandidate{
		{Type: "http", Host: "127.0.0.1", Port: 18090, Source: "linux_system_proxy"},
		{Type: "socks5", Host: "::1", Port: 18091, Source: "linux_system_proxy"},
	}
	if !reflect.DeepEqual(gotManual, wantManual) {
		t.Fatalf("parseGSettingsProxy manual got=%+v, want=%+v", gotManual, wantManual)
	}

	gotNone := parseGSettingsProxy("'none'", "'127.0.0.1'", "18090", "", "0", "@s ''", "0")
	if len(gotNone) != 0 {
		t.Fatalf("expected empty when mode=none, got %+v", gotNone)
	}

	gotInvalid := parseGSettingsProxy("'manual'", "@s ''", "0", "'127.0.0.1'", "70000", "'127.0.0.1'", "-1")
	if len(gotInvalid) != 0 {
		t.Fatalf("expected empty for invalid gsettings values, got %+v", gotInvalid)
	}

	gotUpper := parseGSettingsProxy("'MANUAL'", "'127.0.0.1'", "18090", "", "0", "", "0")
	if len(gotUpper) != 1 || gotUpper[0].Port != 18090 {
		t.Fatalf("expected case-insensitive manual mode parsed, got %+v", gotUpper)
	}
}
