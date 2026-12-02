package i18n

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mockCDPRecord struct {
	TargetID   string
	TargetType string
	Method     string
	ScriptText string
	Identifier string
}

type mockCDPServer struct {
	ln         net.Listener
	srv        *http.Server
	mu         sync.Mutex
	targets    []CDPTarget
	records    []mockCDPRecord
	activeDocs map[string]bool
	pongCount  atomic.Int64
	sendPings  bool
	wsDelay    time.Duration
	nextScript atomic.Int64
}

func newMockCDPServer(t *testing.T, sendPings bool, targets ...CDPTarget) *mockCDPServer {
	t.Helper()
	if len(targets) == 0 {
		targets = []CDPTarget{
			{ID: "page-1", Type: "page", Title: "Antigravity", URL: "http://127.0.0.1/app"},
			{ID: "sw-1", Type: "service_worker", Title: "Worker", URL: "http://127.0.0.1/sw.js"},
			{ID: "bg-1", Type: "background_page", Title: "BG", URL: "http://127.0.0.1/bg.html"},
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	m := &mockCDPServer{
		ln:         ln,
		targets:    targets,
		activeDocs: make(map[string]bool),
		sendPings:  sendPings,
	}
	port := ln.Addr().(*net.TCPAddr).Port
	for i := range m.targets {
		if m.targets[i].WebSocketDebuggerURL == "" {
			m.targets[i].WebSocketDebuggerURL = fmt.Sprintf("ws://127.0.0.1:%d/devtools/page/%s", port, m.targets[i].ID)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		cp := append([]CDPTarget(nil), m.targets...)
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(cp)
	})
	mux.HandleFunc("/devtools/page/", m.handleWS)

	m.srv = &http.Server{Handler: mux}
	go func() { _ = m.srv.Serve(ln) }()
	t.Cleanup(func() { m.Close() })
	return m
}

func (m *mockCDPServer) Port() int { return m.ln.Addr().(*net.TCPAddr).Port }

func (m *mockCDPServer) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = m.srv.Shutdown(ctx)
	_ = m.ln.Close()
}

func (m *mockCDPServer) Records() []mockCDPRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]mockCDPRecord(nil), m.records...)
}

func (m *mockCDPServer) ActiveDocs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.activeDocs))
	for id := range m.activeDocs {
		out = append(out, id)
	}
	return out
}

func (m *mockCDPServer) handleWS(w http.ResponseWriter, r *http.Request) {
	targetID := strings.TrimPrefix(r.URL.Path, "/devtools/page/")
	targetType := ""
	m.mu.Lock()
	for _, tgt := range m.targets {
		if tgt.ID == targetID {
			targetType = tgt.Type
			break
		}
	}
	m.mu.Unlock()

	key := r.Header.Get("Sec-WebSocket-Key")
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(sum[:])

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()

	_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+accept+"\r\n\r\n")

	if m.sendPings {
		_ = writeServerWSFrame(conn, true, 0x9, []byte("ping-probe"))
	}

	br := rw.Reader
	for {
		opcode, payload, err := readClientWSMessage(br)
		if err != nil {
			return
		}
		if opcode == 0x8 {
			return
		}
		if opcode == 0xA {
			if string(payload) == "ping-probe" {
				m.pongCount.Add(1)
			}
			continue
		}
		if opcode == 0x9 {
			_ = writeServerWSFrame(conn, true, 0xA, payload)
			continue
		}

		var req struct {
			ID     int64           `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if json.Unmarshal(payload, &req) != nil {
			continue
		}
		var scriptText string
		var identifier string
		var pMap map[string]any
		if json.Unmarshal(req.Params, &pMap) == nil {
			if s, ok := pMap["source"].(string); ok {
				scriptText = s
			} else if s, ok := pMap["expression"].(string); ok {
				scriptText = s
			}
			if id, ok := pMap["identifier"].(string); ok {
				identifier = id
			}
		}

		m.mu.Lock()
		m.records = append(m.records, mockCDPRecord{
			TargetID:   targetID,
			TargetType: targetType,
			Method:     req.Method,
			ScriptText: scriptText,
			Identifier: identifier,
		})
		m.mu.Unlock()

		if m.wsDelay > 0 {
			time.Sleep(m.wsDelay)
		}

		var resultObj any = map[string]any{}
		switch req.Method {
		case "Page.addScriptToEvaluateOnNewDocument":
			id := fmt.Sprintf("script-%d", m.nextScript.Add(1))
			m.mu.Lock()
			if m.activeDocs == nil {
				m.activeDocs = make(map[string]bool)
			}
			m.activeDocs[id] = true
			m.mu.Unlock()
			resultObj = map[string]any{"identifier": id}
		case "Page.removeScriptToEvaluateOnNewDocument":
			if identifier != "" {
				m.mu.Lock()
				delete(m.activeDocs, identifier)
				m.mu.Unlock()
			}
		case "Runtime.evaluate":
			isStatusQuery := strings.Contains(scriptText, "__agyI18nState.active")
			if isStatusQuery {
				resultObj = map[string]any{"result": map[string]any{"type": "boolean", "value": true}}
			} else {
				resultObj = map[string]any{"result": map[string]any{"type": "boolean", "value": true}}
			}
		}
		respBytes, _ := json.Marshal(map[string]any{
			"id":     req.ID,
			"result": resultObj,
		})

		// 若开启 sendPings，特意使用两帧分片发送响应，检验客户端分片重组能力
		if m.sendPings && len(respBytes) > 8 {
			mid := len(respBytes) / 2
			_ = writeServerWSFrame(conn, false, 0x1, respBytes[:mid])
			_ = writeServerWSFrame(conn, true, 0x0, respBytes[mid:])
		} else {
			_ = writeServerWSFrame(conn, true, 0x1, respBytes)
		}
	}
}

func readClientWSMessage(br *bufio.Reader) (byte, []byte, error) {
	var msgOp byte
	var out []byte
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return 0, nil, err
		}
		fin := (hdr[0] & 0x80) != 0
		op := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		length := uint64(hdr[1] & 0x7F)
		if length == 126 {
			var ext [2]byte
			if _, err := io.ReadFull(br, ext[:]); err != nil {
				return 0, nil, err
			}
			length = uint64(binary.BigEndian.Uint16(ext[:]))
		} else if length == 127 {
			var ext [8]byte
			if _, err := io.ReadFull(br, ext[:]); err != nil {
				return 0, nil, err
			}
			length = binary.BigEndian.Uint64(ext[:])
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(br, mask[:]); err != nil {
				return 0, nil, err
			}
		}
		payload := make([]byte, length)
		if length > 0 {
			if _, err := io.ReadFull(br, payload); err != nil {
				return 0, nil, err
			}
			if masked {
				for i := range payload {
					payload[i] ^= mask[i%4]
				}
			}
		}
		if op == 0x8 || op == 0x9 || op == 0xA {
			return op, payload, nil
		}
		if op != 0x0 {
			msgOp = op
		}
		out = append(out, payload...)
		if fin {
			return msgOp, out, nil
		}
	}
}

func writeServerWSFrame(w io.Writer, fin bool, op byte, payload []byte) error {
	var hdr [10]byte
	if fin {
		hdr[0] = 0x80 | op
	} else {
		hdr[0] = op
	}
	n := len(payload)
	idx := 2
	switch {
	case n <= 125:
		hdr[1] = byte(n)
	case n <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		idx = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		idx = 10
	}
	if _, err := w.Write(hdr[:idx]); err != nil {
		return err
	}
	if n > 0 {
		_, err := w.Write(payload)
		return err
	}
	return nil
}

func TestBuiltinAndCustomDict(t *testing.T) {
	d := BuiltinDict()
	for _, k := range []string{"Settings", "File", "Edit", "View", "Search", "Save", "Cancel", "Proxy", "Language", "Help", "General"} {
		if v, ok := d[k]; !ok || v == "" || v == k {
			t.Fatalf("missing or untranslated builtin dict key %q -> %q", k, v)
		}
	}

	root := t.TempDir()
	emptyPath := filepath.Join(root, "empty.json")
	_ = os.WriteFile(emptyPath, []byte("{}"), 0o644)
	emptyMap, err := LoadCustomDict(emptyPath)
	if err != nil || len(emptyMap) != 0 {
		t.Fatalf("LoadCustomDict empty failed: %v %v", emptyMap, err)
	}

	customPath := filepath.Join(root, "custom.json")
	_ = os.WriteFile(customPath, []byte(`{"Settings": "个性化设置", "CustomAction": "自定义操作"}`), 0o644)
	customMap, err := LoadCustomDict(customPath)
	if err != nil {
		t.Fatalf("LoadCustomDict failed: %v", err)
	}
	merged := MergeDict(customMap)
	if merged["Settings"] != "个性化设置" || merged["CustomAction"] != "自定义操作" || merged["File"] == "" {
		t.Fatalf("MergeDict mismatch: %v", merged)
	}

	if _, err := LoadCustomDict(filepath.Join(root, "missing.json")); err == nil {
		t.Fatalf("expected error for missing custom dict file")
	}
}

func TestDOMScriptNodeVMIsolationAndRevert(t *testing.T) {
	applyJS := BuildDOMTranslatorScript(map[string]string{"CustomLabel": "自定义标签"})
	revertJS := BuildRevertScript()

	for _, kw := range []string{"INPUT", "TEXTAREA", "CODE", "PRE", "data-markdown-root", "contenteditable", "Settings", "设置"} {
		if !strings.Contains(applyJS, kw) {
			t.Fatalf("applyJS missing %q", kw)
		}
	}
	for _, kw := range []string{"disconnect", "nodeValue"} {
		if !strings.Contains(revertJS, kw) {
			t.Fatalf("revertJS missing %q", kw)
		}
	}

	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Log("node not found, verified static JS constraints only")
		return
	}

	applyJSON, _ := json.Marshal(applyJS)
	revertJSON, _ := json.Marshal(revertJS)
	harness := fmt.Sprintf(`
const vm = require('vm');
const applyJS = %s;
const revertJS = %s;

let observerDisconnected = false;
function makeNode(nodeType, tagName, value, attrs, parent) {
  return {
    nodeType,
    tagName: tagName || '',
    nodeName: tagName || '#text',
    nodeValue: value || '',
    textContent: value || '',
    parentElement: parent && parent.nodeType === 1 ? parent : null,
    parentNode: parent || null,
    childNodes: [],
    children: [],
    attributes: attrs || {},
    isConnected: true,
    isContentEditable: !!(attrs && attrs.contenteditable === 'true'),
    getAttribute(k) { return (this.attributes && Object.prototype.hasOwnProperty.call(this.attributes, k)) ? this.attributes[k] : null; },
    hasAttribute(k) { return !!(this.attributes && Object.prototype.hasOwnProperty.call(this.attributes, k)); },
    closest(sel) {
      let cur = this.nodeType === 1 ? this : this.parentElement;
      const parts = String(sel).split(',').map(s => s.trim()).filter(Boolean);
      while (cur) {
        for (const p of parts) {
          if (p.startsWith('[') && p.endsWith(']')) {
            const attr = p.slice(1, -1).split('=')[0].trim();
            if (cur.hasAttribute(attr)) return cur;
          } else if (p.startsWith('.')) {
            const cls = (cur.attributes.class || '').split(/\s+/);
            if (cls.includes(p.slice(1))) return cur;
          } else if (cur.tagName && cur.tagName.toUpperCase() === p.toUpperCase()) {
            return cur;
          }
        }
        cur = cur.parentElement;
      }
      return null;
    },
    appendChild(c) { c.parentNode = this; if (this.nodeType === 1) c.parentElement = this; this.childNodes.push(c); if (c.nodeType === 1) this.children.push(c); return c; }
  };
}

const root = makeNode(1, 'BODY', '', {}, null);
const words = ['Settings', 'File', 'Edit', 'View', 'Search', 'Save', 'Cancel', 'Proxy', 'Language', 'Help', 'General', 'CustomLabel'];
const normals = [];
for (const w of words) {
  const sp = makeNode(1, 'SPAN', '', {}, root);
  const tx = makeNode(3, '', w, {}, sp);
  sp.appendChild(tx);
  root.appendChild(sp);
  normals.push({ orig: w, node: tx });
}

const protectedList = [];
for (const spec of [
  { tag: 'TEXTAREA', attrs: {} },
  { tag: 'CODE', attrs: {} },
  { tag: 'PRE', attrs: {} },
  { tag: 'DIV', attrs: { 'data-markdown-root': '1' } },
  { tag: 'DIV', attrs: { 'contenteditable': 'true' } },
  { tag: 'DIV', attrs: { 'class': 'monaco-editor' } },
  { tag: 'INPUT', attrs: { type: 'text' } }
]) {
  const el = makeNode(1, spec.tag, '', spec.attrs, root);
  root.appendChild(el);
  for (const w of words) {
    const tx = makeNode(3, '', w, {}, el);
    el.appendChild(tx);
    protectedList.push({ tag: spec.tag, orig: w, node: tx });
  }
}

function walkText(node, out) {
  if (node.nodeType === 3) out.push(node);
  for (const c of node.childNodes) walkText(c, out);
}

const sandbox = {
  window: null,
  globalThis: null,
  console,
  setTimeout: () => 1,
  clearTimeout: () => {},
  Node: { TEXT_NODE: 3, ELEMENT_NODE: 1 },
  NodeFilter: { SHOW_TEXT: 4, FILTER_ACCEPT: 1, FILTER_REJECT: 2 },
  MutationObserver: class {
    observe() {}
    disconnect() { observerDisconnected = true; }
  },
  document: {
    body: root,
    documentElement: root,
    createTreeWalker(start, what, filter) {
      const list = [];
      walkText(start || root, list);
      let idx = -1;
      return {
        nextNode() {
          while (++idx < list.length) {
            const n = list[idx];
            if (filter && filter.acceptNode(n) !== 1) continue;
            return n;
          }
          return null;
        }
      };
    }
  }
};
sandbox.window = sandbox;
sandbox.globalThis = sandbox;

vm.runInNewContext(applyJS, sandbox);
for (const n of normals) {
  if (n.node.nodeValue === n.orig || !/[\u4e00-\u9fff]/.test(n.node.nodeValue)) {
    console.error('NORMAL_NOT_TRANSLATED:', n.orig, n.node.nodeValue);
    process.exit(2);
  }
}
for (const p of protectedList) {
  if (p.node.nodeValue !== p.orig) {
    console.error('PROTECTED_MUTATED:', p.tag, p.orig, p.node.nodeValue);
    process.exit(3);
  }
}

vm.runInNewContext(revertJS, sandbox);
if (!observerDisconnected) {
  console.error('OBSERVER_NOT_DISCONNECTED');
  process.exit(4);
}
for (const n of normals) {
  if (n.node.nodeValue !== n.orig) {
    console.error('NOT_REVERTED:', n.orig, n.node.nodeValue);
    process.exit(5);
  }
}
console.log('NODE_VM_OK');
`, string(applyJSON), string(revertJSON))

	jsFile := filepath.Join(t.TempDir(), "dom_test.js")
	if err := os.WriteFile(jsFile, []byte(harness), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(nodeBin, jsFile)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node VM harness failed: %v\noutput:\n%s", err, string(out))
	}
}

func TestDesktopTranslatorCDPApplyLargeFramePingPongFilterAndRevert(t *testing.T) {
	root := t.TempDir()
	userDataDir := filepath.Join(root, "desktop-data")
	_ = os.MkdirAll(userDataDir, 0o755)

	// 1. 缺失 DevToolsActivePort 快速报错并带清晰关键词
	dt := NewDesktopTranslator()
	start := time.Now()
	if res, err := dt.Apply(context.Background(), userDataDir, 0, ""); err == nil || res.Applied {
		t.Fatalf("expected error when DevToolsActivePort missing")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("missing DevToolsActivePort check too slow")
	}

	// 2. 启动带 Ping/Pong 与分片的 MockCDPServer，包含 page + service_worker + background_page
	cdp := newMockCDPServer(t, true)
	activeFile := filepath.Join(userDataDir, "DevToolsActivePort")
	_ = os.WriteFile(activeFile, []byte(fmt.Sprintf("%d\n/devtools/browser/1\n", cdp.Port())), 0o644)

	// 构造 > 70KB 自定义词典测试 RFC6455 127 扩展长度大包发送！
	bigDict := make(map[string]string, 2500)
	for i := 0; i < 2500; i++ {
		bigDict[fmt.Sprintf("CustomUIKey_%04d", i)] = fmt.Sprintf("自定义界面词条_%04d", i)
	}
	bigDictPath := filepath.Join(root, "big_dict.json")
	rawBig, _ := json.Marshal(bigDict)
	_ = os.WriteFile(bigDictPath, rawBig, 0o644)

	res, err := dt.Apply(context.Background(), userDataDir, 0, bigDictPath)
	if err != nil || !res.Applied || !res.InstallDirUntouched || res.Mode != ModeCDPRuntime {
		t.Fatalf("DesktopTranslator.Apply failed: res=%+v err=%v", res, err)
	}
	if cdp.pongCount.Load() < 1 {
		t.Fatalf("expected client to respond Pong to server Ping")
	}

	// 确认 service_worker / background_page 零记录，无冗余 Page.enable RPC，且 > 65KB 脚本完整到达 page
	var sawLargeScript bool
	for _, rec := range cdp.Records() {
		if rec.TargetType != "page" {
			t.Fatalf("non-page target received CDP RPC: %+v", rec)
		}
		if rec.Method == "Page.enable" {
			t.Fatalf("unexpected redundant Page.enable CDP RPC: %+v", rec)
		}
		if len(rec.ScriptText) > 65535 {
			sawLargeScript = true
		}
	}
	if !sawLargeScript {
		t.Fatalf("expected >65KB script payload delivered over RFC6455")
	}

	stRes, err := dt.Status(context.Background(), userDataDir, 0)
	if err != nil || !stRes.Applied {
		t.Fatalf("Status mismatch: res=%+v err=%v", stRes, err)
	}

	// Revert 同样只能向 page 发消息且调 Page.removeScriptToEvaluateOnNewDocument + 含 disconnect 的还原脚本
	revRes, err := dt.Revert(context.Background(), userDataDir, 0)
	if err != nil || revRes.Applied {
		t.Fatalf("Revert failed: res=%+v err=%v", revRes, err)
	}
	var sawRemove, sawRevertEval bool
	for _, rec := range cdp.Records() {
		if rec.TargetType != "page" {
			t.Fatalf("non-page target touched during Revert: %+v", rec)
		}
		if rec.Method == "Page.removeScriptToEvaluateOnNewDocument" {
			sawRemove = true
		}
		if rec.Method == "Runtime.evaluate" && strings.Contains(rec.ScriptText, "disconnect") && strings.Contains(rec.ScriptText, "nodeValue") {
			sawRevertEval = true
		}
	}
	if !sawRemove || !sawRevertEval {
		t.Fatalf("missing revert actions: sawRemove=%v sawRevertEval=%v", sawRemove, sawRevertEval)
	}

	// 3. 仅有 service_worker 无 page 时绝不能返回 Applied=true
	noPageCDP := newMockCDPServer(t, false, CDPTarget{ID: "sw-only", Type: "service_worker", URL: "http://127.0.0.1/sw.js"})
	if noPageRes, err := dt.Apply(context.Background(), userDataDir, noPageCDP.Port(), ""); err == nil || noPageRes.Applied {
		t.Fatalf("expected error and Applied=false when no page target exists, got res=%+v err=%v", noPageRes, err)
	}
	if len(noPageCDP.Records()) != 0 {
		t.Fatalf("service_worker must never receive RPC")
	}

	// 4. 关闭端口后快速失败（< 3.5s）
	cdp.Close()
	t0 := time.Now()
	if _, err := dt.Status(context.Background(), userDataDir, cdp.Port()); err == nil {
		t.Fatalf("expected error on closed CDP port")
	}
	if time.Since(t0) > 3500*time.Millisecond {
		t.Fatalf("Status hung too long on closed CDP port: %s", time.Since(t0))
	}
}

func TestIDELocalizationApplyRevertJSONCAndOfficialCoexistence(t *testing.T) {
	home := t.TempDir()
	ideDot := filepath.Join(home, ".antigravity-ide")
	argvPath := filepath.Join(ideDot, "argv.json")
	_ = os.MkdirAll(ideDot, 0o755)

	// 1. 损坏 argv.json 报错不覆写
	corrupt := []byte("{broken jsonc")
	_ = os.WriteFile(argvPath, corrupt, 0o644)
	if _, err := ApplyIDELocalization(home, true); err == nil {
		t.Fatalf("expected error on corrupt argv.json")
	}
	afterCorrupt, _ := os.ReadFile(argvPath)
	if string(afterCorrupt) != string(corrupt) {
		t.Fatalf("corrupt argv.json overwritten")
	}

	// 2. JSONC 带注释 argv.json 保留原有键值 + 与官方语言包共存
	_ = os.WriteFile(argvPath, []byte("// comment\n{\"enable-crash-reporter\": true,}\n"), 0o644)
	officialPkg := filepath.Join(ideDot, "extensions", "ms-ceintl.vscode-language-pack-zh-hans-1.90.0", "package.json")
	_ = os.MkdirAll(filepath.Dir(officialPkg), 0o755)
	_ = os.WriteFile(officialPkg, []byte(`{"name":"official-zh","keep":true}`), 0o644)
	hOfficialBefore := sha256Hex(t, officialPkg)

	res, err := ApplyIDELocalization(home, true)
	if err != nil || !res.Applied || res.Mode != ModeUserLang || !res.InstallDirUntouched {
		t.Fatalf("ApplyIDELocalization failed: res=%+v err=%v", res, err)
	}
	var m map[string]any
	rawArgv, _ := os.ReadFile(argvPath)
	if err := json.Unmarshal(rawArgv, &m); err != nil {
		t.Fatal(err)
	}
	if m["locale"] != "zh-cn" || m["enable-crash-reporter"] != true {
		t.Fatalf("argv.json merge mismatch: %v", m)
	}

	// 检查语言包与 NLS 翻译键
	packPkgPath := filepath.Join(ideDot, "extensions", ideLangPackDirName, "package.json")
	packTransPath := filepath.Join(ideDot, "extensions", ideLangPackDirName, "translations", "antigravity.zh-cn.json")
	if _, err := os.Stat(packPkgPath); err != nil {
		t.Fatalf("missing supplemental package.json: %v", err)
	}
	transBytes, err := os.ReadFile(packTransPath)
	if err != nil || !strings.Contains(string(transBytes), "antigravity.") || !strings.Contains(string(transBytes), "agy.") {
		t.Fatalf("invalid supplemental translations json: err=%v body=%s", err, string(transBytes))
	}

	st, err := IDELocalizationStatus(home)
	if err != nil || !st.Applied {
		t.Fatalf("IDELocalizationStatus mismatch: %+v err=%v", st, err)
	}

	// 3. Revert 清理自建扩展并移除 locale，保留原键与官方扩展，无 .tmp 残留
	rev, err := RevertIDELocalization(home)
	if err != nil || rev.Applied {
		t.Fatalf("RevertIDELocalization failed: %+v err=%v", rev, err)
	}
	if sha256Hex(t, officialPkg) != hOfficialBefore {
		t.Fatalf("official language pack touched!")
	}
	if _, err := os.Stat(filepath.Join(ideDot, "extensions", ideLangPackDirName)); !os.IsNotExist(err) {
		t.Fatalf("managed extension still exists after revert")
	}
	var mAfter map[string]any
	rawAfter, _ := os.ReadFile(argvPath)
	_ = json.Unmarshal(rawAfter, &mAfter)
	if _, hasLoc := mAfter["locale"]; hasLoc || mAfter["enable-crash-reporter"] != true {
		t.Fatalf("argv.json after revert mismatch: %v", mAfter)
	}
	_ = filepath.WalkDir(ideDot, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(strings.ToLower(d.Name()), ".tmp") {
			t.Fatalf("leftover .tmp file: %s", path)
		}
		return nil
	})
}

func sha256Hex(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestBoundaryMatrixHelpAndASTCompliance(t *testing.T) {
	matrix := BoundaryMatrix()
	if len(matrix) != 3 {
		t.Fatalf("expected 3 target boundaries, got %d", len(matrix))
	}
	byID := make(map[string]TargetBoundaryReport)
	for _, r := range matrix {
		byID[r.TargetID] = r
		if r.Mechanism == "" || r.TechnicalBasis == "" || len(r.SupportedScope) == 0 || len(r.UnsupportedScope) == 0 {
			t.Fatalf("incomplete boundary report: %+v", r)
		}
	}
	if byID["antigravity"].ModificationLevel != "zero_install_mod" ||
		byID["antigravity_ide"].ModificationLevel != "zero_install_mod" ||
		byID["agy"].ModificationLevel != ModeWrapperOnly {
		t.Fatalf("unexpected modification levels: %+v", byID)
	}

	rawJSON, _ := json.Marshal(matrix)
	low := strings.ToLower(string(rawJSON))
	if !strings.Contains(low, "antigravity.plugins") || !strings.Contains(low, "mcp") || !strings.Contains(low, "credential manager") {
		t.Fatalf("missing third-party plugin/MCP OAuth isolation boundary disclosure: %s", string(rawJSON))
	}

	help := CLIHelpText()
	for _, kw := range []string{"配置", "探测", "代理", "诊断", "汉化"} {
		if !strings.Contains(help, kw) {
			t.Fatalf("CLIHelpText missing %q", kw)
		}
	}
	banner := RunWrapperBanner("p1", "127.0.0.1:17890", "")
	if !strings.Contains(banner, "未配置上游") {
		t.Fatalf("RunWrapperBanner missing empty upstream warning: %s", banner)
	}

	forbidden := []string{
		"accounts." + "google.com",
		"oauth2." + "googleapis.com",
		"generativelanguage." + "googleapis.com",
		"gemini:" + "antigravity",
		"Cred" + "ReadW",
		"Cred" + "WriteW",
		"Cred" + "Read",
		"Cred" + "Write",
		"Create" + "Certificate",
	}
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() {
			return wErr
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		af, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		ast.Inspect(af, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.BasicLit:
				if node.Kind == token.STRING {
					if unq, err := strconv.Unquote(node.Value); err == nil {
						for _, f := range forbidden {
							if strings.Contains(strings.ToLower(unq), strings.ToLower(f)) {
								t.Errorf("AST compliance redline violated: %q in %s", f, path)
							}
						}
					}
				}
			case *ast.Ident:
				for _, f := range forbidden {
					if node.Name == f {
						t.Errorf("AST compliance redline ident %q in %s", f, path)
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRegressionCDPWebSocketIPv6DefaultPort(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"ws://[::1]/devtools/page/1", "[::1]:80"},
		{"wss://[::1]/devtools/page/1", "[::1]:443"},
		{"ws://[::1]:9222/devtools/page/1", "[::1]:9222"},
		{"ws://127.0.0.1/devtools/page/1", "127.0.0.1:80"},
		{"wss://localhost/devtools/page/1", "localhost:443"},
	}
	for _, tc := range cases {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", tc.raw, err)
		}
		if got := resolveCDPWebSocketHost(u); got != tc.want {
			t.Fatalf("resolveCDPWebSocketHost(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, dialErr := dialCDPWebSocket(ctx, "ws://[::1]/devtools/page/1")
	if dialErr != nil && strings.Contains(dialErr.Error(), "missing port") {
		t.Fatalf("dialCDPWebSocket still failed with missing port on IPv6 default-port URL: %v", dialErr)
	}
}

func TestRegressionDOMCharacterDataReuseNodeRevert(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not found, skipping VM characterData regression")
	}

	applyJS := BuildDOMTranslatorScript(nil)
	revertJS := BuildRevertScript()
	applyJSON, _ := json.Marshal(applyJS)
	revertJSON, _ := json.Marshal(revertJS)

	harness := fmt.Sprintf(`
const vm = require('vm');
const applyJS = %s;
const revertJS = %s;

let observerCallback = null;
function makeNode(nodeType, tagName, value, parent) {
  return {
    nodeType,
    tagName: tagName || '',
    nodeValue: value || '',
    parentElement: parent && parent.nodeType === 1 ? parent : null,
    parentNode: parent || null,
    childNodes: [],
    attributes: {},
    getAttribute() { return null; },
    hasAttribute() { return false; },
    appendChild(c) { c.parentNode = this; if (this.nodeType === 1) c.parentElement = this; this.childNodes.push(c); return c; }
  };
}

const body = makeNode(1, 'BODY', '', null);
const span1 = makeNode(1, 'SPAN', '', body);
const textReuseDict = makeNode(3, '', 'Settings', span1);
span1.appendChild(textReuseDict);
body.appendChild(span1);

const span2 = makeNode(1, 'SPAN', '', body);
const textReuseRaw = makeNode(3, '', 'Search', span2);
span2.appendChild(textReuseRaw);
body.appendChild(span2);

function walkText(n, out) {
  if (n.nodeType === 3) out.push(n);
  for (const c of n.childNodes) walkText(c, out);
}

const sandbox = {
  window: null,
  globalThis: null,
  console,
  Node: { TEXT_NODE: 3, ELEMENT_NODE: 1 },
  NodeFilter: { SHOW_TEXT: 4, FILTER_ACCEPT: 1, FILTER_REJECT: 2 },
  MutationObserver: class {
    constructor(cb) { observerCallback = cb; }
    observe() {}
    disconnect() {}
  },
  document: {
    body,
    documentElement: body,
    createTreeWalker(start, what, filter) {
      const list = [];
      walkText(start || body, list);
      let idx = -1;
      return {
        nextNode() {
          while (++idx < list.length) {
            if (filter && filter.acceptNode(list[idx]) !== 1) continue;
            return list[idx];
          }
          return null;
        }
      };
    }
  }
};
sandbox.window = sandbox;
sandbox.globalThis = sandbox;

vm.runInNewContext(applyJS, sandbox);
if (textReuseDict.nodeValue !== '设置' || textReuseRaw.nodeValue !== '搜索') {
  console.error('INITIAL_TRANSLATE_FAILED:', textReuseDict.nodeValue, textReuseRaw.nodeValue);
  process.exit(2);
}

// 模拟前端框架原地复用两个文本节点
textReuseDict.nodeValue = 'File';
textReuseRaw.nodeValue = 'UntranslatedCustomLabel';
observerCallback([
  { type: 'characterData', target: textReuseDict },
  { type: 'characterData', target: textReuseRaw }
]);

if (textReuseDict.nodeValue !== '文件') {
  console.error('REUSED_DICT_NODE_NOT_RETRANSLATED:', textReuseDict.nodeValue);
  process.exit(3);
}
if (textReuseRaw.nodeValue !== 'UntranslatedCustomLabel') {
  console.error('REUSED_RAW_NODE_CORRUPTED:', textReuseRaw.nodeValue);
  process.exit(4);
}

vm.runInNewContext(revertJS, sandbox);
if (textReuseDict.nodeValue !== 'File') {
  console.error('STALE_REVERT_DICT_NODE:', textReuseDict.nodeValue);
  process.exit(5);
}
if (textReuseRaw.nodeValue !== 'UntranslatedCustomLabel') {
  console.error('STALE_REVERT_RAW_NODE:', textReuseRaw.nodeValue);
  process.exit(6);
}
console.log('CHAR_DATA_REVERT_OK');
`, string(applyJSON), string(revertJSON))

	jsFile := filepath.Join(t.TempDir(), "chardata_test.js")
	if err := os.WriteFile(jsFile, []byte(harness), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(nodeBin, jsFile).CombinedOutput()
	if err != nil {
		t.Fatalf("node VM characterData harness failed: %v\noutput:\n%s", err, string(out))
	}
}

func TestRegressionIDELocalizationCommentsOnlyArgv(t *testing.T) {
	home := t.TempDir()
	ideDot := filepath.Join(home, ".antigravity-ide")
	argvPath := filepath.Join(ideDot, "argv.json")
	_ = os.MkdirAll(ideDot, 0o755)

	// 1. 纯注释 argv.json 应兼容视为 {}
	if err := os.WriteFile(argvPath, []byte("// user argv\n/* nothing */\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := ApplyIDELocalization(home, true)
	if err != nil || !res.Applied {
		t.Fatalf("ApplyIDELocalization on comments-only argv.json failed: res=%+v err=%v", res, err)
	}
	var m map[string]any
	raw, _ := os.ReadFile(argvPath)
	if err := json.Unmarshal(raw, &m); err != nil || m["locale"] != "zh-cn" {
		t.Fatalf("expected locale=zh-cn, got %v err=%v", m, err)
	}

	// 2. 未闭合块注释应严格报错且保留原文件
	unclosed := []byte("/* broken argv comment")
	_ = os.WriteFile(argvPath, unclosed, 0o644)
	if _, err := ApplyIDELocalization(home, true); err == nil {
		t.Fatalf("expected error on unterminated block comment in argv.json")
	}
	after, _ := os.ReadFile(argvPath)
	if string(after) != string(unclosed) {
		t.Fatalf("unterminated block comment argv.json overwritten")
	}
}

func TestDesktopTranslatorMultiPortSamePageIDIsolationAndReapply(t *testing.T) {
	cdpA := newMockCDPServer(t, false, CDPTarget{ID: "stub-page-1", Type: "page", URL: "http://127.0.0.1/app-a"})
	cdpB := newMockCDPServer(t, false, CDPTarget{ID: "stub-page-1", Type: "page", URL: "http://127.0.0.1/app-b"})
	cdpB.nextScript.Store(100)

	dt := NewDesktopTranslator()
	ctx := context.Background()

	// 1. 两个不同端口返回相同 page.ID ("stub-page-1")，先后 Apply
	resA1, err := dt.Apply(ctx, "", cdpA.Port(), "")
	if err != nil || !resA1.Applied {
		t.Fatalf("Apply cdpA #1 failed: res=%+v err=%v", resA1, err)
	}
	resB1, err := dt.Apply(ctx, "", cdpB.Port(), "")
	if err != nil || !resB1.Applied {
		t.Fatalf("Apply cdpB #1 failed: res=%+v err=%v", resB1, err)
	}

	// 2. 同一 port:page.ID 重复 Apply，必须先移除旧脚本 ("script-1") 再注册新脚本 ("script-2")
	resA2, err := dt.Apply(ctx, "", cdpA.Port(), "")
	if err != nil || !resA2.Applied {
		t.Fatalf("Apply cdpA #2 failed: res=%+v err=%v", resA2, err)
	}
	recsA := cdpA.Records()
	removeIdx, secondAddIdx := -1, -1
	addCount := 0
	for i, rec := range recsA {
		if rec.Method == "Page.removeScriptToEvaluateOnNewDocument" && rec.Identifier == "script-1" {
			removeIdx = i
		}
		if rec.Method == "Page.addScriptToEvaluateOnNewDocument" {
			addCount++
			if addCount == 2 {
				secondAddIdx = i
			}
		}
	}
	if removeIdx < 0 || secondAddIdx < 0 || removeIdx > secondAddIdx {
		t.Fatalf("expected old script-1 removed before second addScript on cdpA, records=%+v", recsA)
	}

	// 3. Revert cdpA 仅移除 cdpA 最新脚本 "script-2"，绝不干扰 cdpB 的 "script-101"
	revA, err := dt.Revert(ctx, "", cdpA.Port())
	if err != nil || revA.Applied {
		t.Fatalf("Revert cdpA failed: res=%+v err=%v", revA, err)
	}
	var removedA2 bool
	for _, rec := range cdpA.Records() {
		if rec.Method == "Page.removeScriptToEvaluateOnNewDocument" && rec.Identifier == "script-2" {
			removedA2 = true
		}
	}
	if !removedA2 {
		t.Fatalf("expected Revert(cdpA) to remove script-2, records=%+v", cdpA.Records())
	}
	for _, rec := range cdpB.Records() {
		if rec.Method == "Page.removeScriptToEvaluateOnNewDocument" {
			t.Fatalf("Revert(cdpA) unexpectedly touched cdpB: %+v", rec)
		}
	}

	// 4. Revert cdpB 准确移除 cdpB 自己的 "script-101"
	revB, err := dt.Revert(ctx, "", cdpB.Port())
	if err != nil || revB.Applied {
		t.Fatalf("Revert cdpB failed: res=%+v err=%v", revB, err)
	}
	var removedB101 bool
	for _, rec := range cdpB.Records() {
		if rec.Method == "Page.removeScriptToEvaluateOnNewDocument" && rec.Identifier == "script-101" {
			removedB101 = true
		}
	}
	if !removedB101 {
		t.Fatalf("expected Revert(cdpB) to remove script-101, records=%+v", cdpB.Records())
	}
}

func TestDesktopTranslatorConcurrentSameTargetNoScriptLeak(t *testing.T) {
	cdp1 := newMockCDPServer(t, false, CDPTarget{ID: "stub-page-1", Type: "page", URL: "http://127.0.0.1/race-1"})
	cdp1.wsDelay = 15 * time.Millisecond

	cdp2 := newMockCDPServer(t, false, CDPTarget{ID: "stub-page-1", Type: "page", URL: "http://127.0.0.1/race-2"})
	cdp2.wsDelay = 15 * time.Millisecond
	cdp2.nextScript.Store(100)

	dt := NewDesktopTranslator()
	ctx := context.Background()

	const sameTargetGoroutines = 8
	const otherTargetGoroutines = 2
	startGate := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, sameTargetGoroutines+otherTargetGoroutines)

	// 并发向同一 port:page.ID 发起 8 次 Apply，同时向另一 port:page.ID 并发发起 2 次 Apply
	for i := 0; i < sameTargetGoroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startGate
			res, err := dt.Apply(ctx, "", cdp1.Port(), "")
			if err != nil {
				errs <- fmt.Errorf("cdp1 Apply error: %w", err)
				return
			}
			if !res.Applied {
				errs <- fmt.Errorf("cdp1 Apply returned applied=false: %+v", res)
			}
		}()
	}
	for i := 0; i < otherTargetGoroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startGate
			res, err := dt.Apply(ctx, "", cdp2.Port(), "")
			if err != nil {
				errs <- fmt.Errorf("cdp2 Apply error: %w", err)
				return
			}
			if !res.Applied {
				errs <- fmt.Errorf("cdp2 Apply returned applied=false: %+v", res)
			}
		}()
	}

	close(startGate)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	// Revert 前，同一 port:page.ID 上必须只保留最新 1 个活跃脚本（前 7 个已在各次 Apply 内部移除）
	if active1 := cdp1.ActiveDocs(); len(active1) != 1 {
		t.Fatalf("expected exactly 1 active doc script on cdp1 before Revert, got %v", active1)
	}
	if active2 := cdp2.ActiveDocs(); len(active2) != 1 {
		t.Fatalf("expected exactly 1 active doc script on cdp2 before Revert, got %v", active2)
	}

	// 调用 1 次 Revert，所有已注册脚本句柄必须 100% 清理、0 孤儿残留
	rev1, err := dt.Revert(ctx, "", cdp1.Port())
	if err != nil || rev1.Applied {
		t.Fatalf("Revert(cdp1) failed: res=%+v err=%v", rev1, err)
	}
	rev2, err := dt.Revert(ctx, "", cdp2.Port())
	if err != nil || rev2.Applied {
		t.Fatalf("Revert(cdp2) failed: res=%+v err=%v", rev2, err)
	}

	if active1After := cdp1.ActiveDocs(); len(active1After) != 0 {
		t.Fatalf("orphan document scripts leaked on cdp1 after Revert: %v", active1After)
	}
	if active2After := cdp2.ActiveDocs(); len(active2After) != 0 {
		t.Fatalf("orphan document scripts leaked on cdp2 after Revert: %v", active2After)
	}

	add1, rem1 := 0, 0
	for _, rec := range cdp1.Records() {
		switch rec.Method {
		case "Page.addScriptToEvaluateOnNewDocument":
			add1++
		case "Page.removeScriptToEvaluateOnNewDocument":
			rem1++
		}
	}
	if add1 != sameTargetGoroutines || rem1 != sameTargetGoroutines {
		t.Fatalf("expected add=%d remove=%d on cdp1, got add=%d remove=%d", sameTargetGoroutines, sameTargetGoroutines, add1, rem1)
	}
}

func TestCDPWebSocketFragmentStateMachineAndResolvePortEdges(t *testing.T) {
	// 1. 辅助启动单次连接可控服务端并验证 readMessage RFC6455 状态机
	runRawServer := func(send func(net.Conn)) error {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			br := bufio.NewReader(c)
			var secKey string
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if strings.HasPrefix(strings.ToLower(line), "sec-websocket-key:") {
					secKey = strings.TrimSpace(line[len("sec-websocket-key:"):])
				}
				if line == "\r\n" {
					break
				}
			}
			_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+computeWSAccept(secKey)+"\r\n\r\n")
			send(c)
		}()

		ws, err := dialCDPWebSocket(context.Background(), fmt.Sprintf("ws://%s/devtools/page/1", ln.Addr().String()))
		if err != nil {
			t.Fatalf("dialCDPWebSocket failed: %v", err)
		}
		defer func() {
			_ = ws.close()
			<-done
		}()
		_, _, readErr := ws.readMessage()
		return readErr
	}

	// 1a. 分片途中穿插新非 0x0 数据帧必须报错（不可静默丢弃前片）
	if err := runRawServer(func(c net.Conn) {
		_ = writeServerWSFrame(c, false, 0x1, []byte("hello "))
		_ = writeServerWSFrame(c, true, 0x1, []byte("world"))
	}); err == nil || !strings.Contains(err.Error(), "in progress") {
		t.Fatalf("expected RFC6455 interleaved data frame error, got %v", err)
	}

	// 1b. 分片控制帧 (!fin Ping) 必须拒绝
	if err := runRawServer(func(c net.Conn) {
		_ = writeServerWSFrame(c, false, 0x9, []byte("p"))
	}); err == nil || !strings.Contains(err.Error(), "fragmented") {
		t.Fatalf("expected fragmented control frame error, got %v", err)
	}

	// 1c. 控制帧载荷 > 125 必须拒绝
	if err := runRawServer(func(c net.Conn) {
		_ = writeServerWSFrame(c, true, 0x9, make([]byte, 126))
	}); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("expected oversized control frame error, got %v", err)
	}

	// 1d. 累加分片总长度超过 16MB 必须拒绝
	if err := runRawServer(func(c net.Conn) {
		chunk := make([]byte, 9*1024*1024)
		_ = writeServerWSFrame(c, false, 0x2, chunk)
		_ = writeServerWSFrame(c, true, 0x0, chunk)
	}); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("expected oversized fragmented message error, got %v", err)
	}

	// 2. ResolveCDPPort 边界测试
	if _, err := ResolveCDPPort("", 65536); err == nil {
		t.Fatalf("expected ResolveCDPPort(>65535) error")
	}
	dir := t.TempDir()
	portFile := filepath.Join(dir, "DevToolsActivePort")
	_ = os.WriteFile(portFile, []byte("  \r\n "), 0o644)
	if _, err := ResolveCDPPort(dir, 0); err == nil {
		t.Fatalf("expected empty DevToolsActivePort error")
	}
	_ = os.WriteFile(portFile, []byte("not-a-port\n/devtools/browser/1\n"), 0o644)
	if _, err := ResolveCDPPort(dir, 0); err == nil {
		t.Fatalf("expected non-numeric DevToolsActivePort error")
	}
	bomPort := append([]byte{0xEF, 0xBB, 0xBF}, []byte("9333\n/devtools/browser/1\n")...)
	_ = os.WriteFile(portFile, bomPort, 0o644)
	gotPort, err := ResolveCDPPort(dir, 0)
	if err != nil || gotPort != 9333 {
		t.Fatalf("expected ResolveCDPPort with UTF-8 BOM = 9333, got %d err=%v", gotPort, err)
	}
}
