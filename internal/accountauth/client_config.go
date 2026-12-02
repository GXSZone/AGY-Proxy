package accountauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"debug/gosym"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/agy-proxy/agy-proxy/internal/config"
	"github.com/agy-proxy/agy-proxy/internal/detector"
)

const (
	EnvOAuthClientID     = "AGY_PROXY_OAUTH_CLIENT_ID"
	EnvOAuthClientSecret = "AGY_PROXY_OAUTH_CLIENT_SECRET"
)

var (
	// 分段拼接构造正则，确保源码字面量不含任何真实密钥形态。
	clientIDRegex     = regexp.MustCompile(`[0-9]{12,13}-[a-z0-9]{32}\.apps\.googleusercontent\.com`)
	clientSecretRegex = regexp.MustCompile("GOCSPX" + "-[A-Za-z0-9_-]{28}")

	clientCacheMu   sync.Mutex
	clientCache     = make(map[string]OAuthClientConfig)
	resolveMu       sync.Mutex
	discoveredCache = make(map[string]string)

	consumerFuncHints = []string{
		"consumerFlowBase",
		"consumerOAuthFlow",
		"loopbackLogin",
		"newBrowserLogin",
		"codeassistclient.getOAuth2Config",
		"getOAuth2Config",
	}
)

// ClientResolveOptions 控制 OAuth2 公开客户端配置提取策略。
type ClientResolveOptions struct {
	ClientID     string
	ClientSecret string
	BinaryPaths  []string
	NoRegistry   bool
}

// ResolveOAuthClient 解析消费者端 OAuth2 Client（零硬编码：显式参数 -> 环境变量 -> 本机官方二进制只读提取）。
func ResolveOAuthClient(ctx context.Context, cfg *config.Config, opts ClientResolveOptions) (*OAuthClientConfig, error) {
	if id := strings.TrimSpace(opts.ClientID); id != "" && strings.TrimSpace(opts.ClientSecret) != "" {
		return &OAuthClientConfig{
			ClientID:     id,
			ClientSecret: strings.TrimSpace(opts.ClientSecret),
			Source:       "explicit",
		}, nil
	}

	if id := strings.TrimSpace(os.Getenv(EnvOAuthClientID)); id != "" {
		if sec := strings.TrimSpace(os.Getenv(EnvOAuthClientSecret)); sec != "" {
			return &OAuthClientConfig{
				ClientID:     id,
				ClientSecret: sec,
				Source:       "env",
			}, nil
		}
	}

	candidates := append([]string(nil), opts.BinaryPaths...)
	var discKey string
	if len(candidates) == 0 {
		resolveMu.Lock()
		defer resolveMu.Unlock()
		discKey = discoverCacheKey(cfg, opts.NoRegistry)
		if cachedBin := discoveredCache[discKey]; cachedBin != "" {
			if cfgHit, ok := tryResolveCandidateBinary(cachedBin); ok {
				return cfgHit, nil
			}
			delete(discoveredCache, discKey)
		}
		candidates = discoverOfficialClientBinaries(ctx, cfg, opts.NoRegistry)
	}
	if len(candidates) == 0 {
		return nil, errors.New("未找到官方 Antigravity / agy 二进制文件，且未设置 " + EnvOAuthClientID + "/" + EnvOAuthClientSecret)
	}

	var errs []string
	for _, binPath := range candidates {
		binPath = strings.TrimSpace(binPath)
		if binPath == "" {
			continue
		}
		st, statErr := os.Stat(binPath)
		if statErr != nil || st.IsDir() {
			continue
		}
		cacheKey := fmt.Sprintf("%s|%d|%d", filepath.Clean(binPath), st.Size(), st.ModTime().UnixNano())
		clientCacheMu.Lock()
		cached, ok := clientCache[cacheKey]
		clientCacheMu.Unlock()
		if ok {
			if discKey != "" {
				cacheDiscoveredBinaryLocked(discKey, filepath.Clean(binPath))
			}
			cp := cached
			return &cp, nil
		}

		extracted, err := extractConsumerClientFromBinary(binPath)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", filepath.Base(binPath), err))
			continue
		}
		clientCacheMu.Lock()
		clientCache[cacheKey] = *extracted
		clientCacheMu.Unlock()
		if discKey != "" {
			cacheDiscoveredBinaryLocked(discKey, filepath.Clean(binPath))
		}
		cp := *extracted
		return &cp, nil
	}

	return nil, fmt.Errorf("未能从官方客户端只读提取 OAuth2 Consumer Client（%s）", strings.Join(errs, "; "))
}

const maxDiscoveredCacheEntries = 64

func cacheDiscoveredBinaryLocked(key, binPath string) {
	if len(discoveredCache) >= maxDiscoveredCacheEntries {
		clear(discoveredCache)
	}
	discoveredCache[key] = binPath
}

func discoverCacheKey(cfg *config.Config, noRegistry bool) string {
	h := sha256.New()
	writeKV := func(k, v string) {
		_, _ = fmt.Fprintf(h, "%d:%s=%d:%s\n", len(k), k, len(v), v)
	}
	effectiveNR := noRegistry || os.Getenv("AGY_PROXY_NO_REGISTRY") == "1"
	if effectiveNR {
		writeKV("nr", "1")
	} else {
		writeKV("nr", "0")
	}
	for _, envKey := range []string{
		"PATH",
		"LOCALAPPDATA",
		"APPDATA",
		"USERPROFILE",
		"HOME",
		"ProgramFiles",
		"ProgramFiles(x86)",
		"ProgramData",
		"PUBLIC",
		"AGY_PROXY_NO_REGISTRY",
	} {
		if val, ok := os.LookupEnv(envKey); ok {
			writeKV("env:"+envKey, "1:"+val)
		} else {
			writeKV("env:"+envKey, "0:")
		}
	}
	if cfg != nil && len(cfg.TargetOverrides) > 0 {
		keys := make([]string, 0, len(cfg.TargetOverrides))
		for k := range cfg.TargetOverrides {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			writeKV("ovr:"+k, cfg.TargetOverrides[k])
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func tryResolveCandidateBinary(binPath string) (*OAuthClientConfig, bool) {
	st, err := os.Stat(binPath)
	if err != nil || st.IsDir() {
		return nil, false
	}
	cacheKey := fmt.Sprintf("%s|%d|%d", filepath.Clean(binPath), st.Size(), st.ModTime().UnixNano())
	clientCacheMu.Lock()
	cached, ok := clientCache[cacheKey]
	clientCacheMu.Unlock()
	if !ok {
		return nil, false
	}
	cp := cached
	return &cp, true
}

func discoverOfficialClientBinaries(ctx context.Context, cfg *config.Config, noRegistry bool) []string {
	targets, err := detector.DetectAll(ctx, cfg, detector.DetectOptions{NoRegistry: noRegistry})
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	addPath := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		key := clean
		if runtime.GOOS == "windows" {
			key = strings.ToLower(clean)
		}
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, clean)
	}

	// 优先顺序：agy 可执行文件 -> 其同级目录下的 language_server -> 其余目标安装目录下的 language_server
	for _, t := range targets {
		if t.ID == detector.TargetCLI && t.Installed {
			addPath(t.ExecutablePath)
			for _, ep := range t.ExtraPaths {
				addPath(ep)
			}
			if t.ExecutablePath != "" {
				findLanguageServerSiblings(filepath.Dir(t.ExecutablePath), addPath)
			}
		}
	}
	for _, t := range targets {
		if t.Installed && t.InstallDir != "" {
			findLanguageServerInTree(t.InstallDir, addPath)
		}
	}
	return out
}

func findLanguageServerSiblings(dir string, add func(string)) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		low := strings.ToLower(e.Name())
		if strings.HasPrefix(low, "language_server") {
			add(filepath.Join(dir, e.Name()))
		}
	}
}

func findLanguageServerInTree(root string, add func(string)) {
	cleanRoot := filepath.Clean(root)
	_ = filepath.WalkDir(cleanRoot, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, relErr := filepath.Rel(cleanRoot, p)
		if relErr != nil || rel == "." {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		depth := strings.Count(filepath.ToSlash(rel), "/") + 1
		if d.IsDir() {
			if depth > 6 {
				return filepath.SkipDir
			}
			switch strings.ToLower(d.Name()) {
			case "node_modules", ".git", ".hg", ".svn", "locales", "cache", "caches":
				return filepath.SkipDir
			}
			return nil
		}
		low := strings.ToLower(d.Name())
		if strings.HasPrefix(low, "language_server") {
			add(p)
		}
		return nil
	})
}

type sectionSlice struct {
	name   string
	va     uint64
	data   []byte
	isText bool
	isData bool
}

type parsedBinary struct {
	arch       string // "amd64" | "arm64" | ""
	sections   []sectionSlice
	pclntab    []byte
	symtab     []byte
	textStart  uint64
	sourcePath string
}

type stringHit struct {
	val string
	va  uint64
}

func extractConsumerClientFromBinary(binPath string) (*OAuthClientConfig, error) {
	pb, err := loadBinarySections(binPath)
	if err != nil {
		return nil, err
	}

	var idHits []stringHit
	var secHits []stringHit
	var aicodeVAs []uint64
	var nonConsumerVAs []uint64

	aicodeNeedle := []byte(RequiredAICodeScope)
	entNeedle := []byte("enterpriseFlowBase")
	mcpNeedle := []byte("cortex/utils/mcp")

	for _, sec := range pb.sections {
		if !sec.isData || len(sec.data) == 0 {
			continue
		}
		for _, idx := range clientIDRegex.FindAllIndex(sec.data, -1) {
			idHits = append(idHits, stringHit{
				val: string(sec.data[idx[0]:idx[1]]),
				va:  sec.va + uint64(idx[0]),
			})
		}
		for _, idx := range clientSecretRegex.FindAllIndex(sec.data, -1) {
			secHits = append(secHits, stringHit{
				val: string(sec.data[idx[0]:idx[1]]),
				va:  sec.va + uint64(idx[0]),
			})
		}
		for _, off := range findAllBytes(sec.data, aicodeNeedle) {
			aicodeVAs = append(aicodeVAs, sec.va+uint64(off))
		}
		for _, needle := range [][]byte{entNeedle, mcpNeedle} {
			for _, off := range findAllBytes(sec.data, needle) {
				nonConsumerVAs = append(nonConsumerVAs, sec.va+uint64(off))
			}
		}
	}

	idHits = dedupStringHits(idHits)
	secHits = dedupStringHits(secHits)

	if len(idHits) == 0 || len(secHits) == 0 {
		return nil, errors.New("binary does not contain consumer OAuth2 client pattern")
	}
	if len(idHits) == 1 && len(secHits) == 1 {
		return &OAuthClientConfig{
			ClientID:     idHits[0].val,
			ClientSecret: secHits[0].val,
			Source:       "binary:" + filepath.Base(binPath),
		}, nil
	}

	// 收集所有 VA 查找表以进行指令反解匹配
	idByVA := make(map[uint64]stringHit, len(idHits))
	for _, h := range idHits {
		idByVA[h.va] = h
	}
	secByVA := make(map[uint64]stringHit, len(secHits))
	for _, h := range secHits {
		secByVA[h.va] = h
	}
	aicodeSet := make(map[uint64]struct{}, len(aicodeVAs))
	for _, va := range aicodeVAs {
		aicodeSet[va] = struct{}{}
	}
	nonConsSet := make(map[uint64]struct{}, len(nonConsumerVAs))
	for _, va := range nonConsumerVAs {
		nonConsSet[va] = struct{}{}
	}

	// 路径 1：解析 .gopclntab，优先在 Consumer 相关函数体区间内锁定成对引用
	if len(pb.pclntab) > 0 && pb.arch != "" {
		lt := gosym.NewLineTable(pb.pclntab, pb.textStart)
		if tab, tErr := gosym.NewTable(pb.symtab, lt); tErr == nil && len(tab.Funcs) > 0 {
			if cid, csec, ok := matchByGoSymbols(pb, tab, idByVA, secByVA); ok {
				return &OAuthClientConfig{
					ClientID:     cid,
					ClientSecret: csec,
					Source:       "binary-gosym:" + filepath.Base(binPath),
				}, nil
			}
		}
	}

	// 路径 2：无符号表或函数改名时，扫描全 .text 段局部 512B 窗口成对引用 + aicode 权重打分
	if pb.arch != "" {
		if cid, csec, ok := matchByCodeWindow(pb, idByVA, secByVA, aicodeSet, nonConsSet); ok {
			return &OAuthClientConfig{
				ClientID:     cid,
				ClientSecret: csec,
				Source:       "binary-window:" + filepath.Base(binPath),
			}, nil
		}
	}

	// 路径 3：纯数据段邻近退化匹配（如无代码段引用的最小化测试夹具）
	if len(aicodeVAs) > 0 {
		bestID := closestHit(idHits, aicodeVAs)
		bestSec := closestHit(secHits, []uint64{bestID.va})
		return &OAuthClientConfig{
			ClientID:     bestID.val,
			ClientSecret: bestSec.val,
			Source:       "binary-proximity:" + filepath.Base(binPath),
		}, nil
	}

	return nil, fmt.Errorf("ambiguous OAuth2 client candidates (%d ids, %d secrets)", len(idHits), len(secHits))
}

func matchByGoSymbols(pb *parsedBinary, tab *gosym.Table, idByVA, secByVA map[uint64]stringHit) (string, string, bool) {
	type pairScore struct {
		cid  string
		sec  string
		hits int
	}
	scores := make(map[string]*pairScore)

	for i := range tab.Funcs {
		fn := &tab.Funcs[i]
		if !matchesConsumerFuncHint(fn.Name) {
			continue
		}
		code, baseVA := sliceCodeRange(pb, fn.Entry, fn.End)
		if len(code) == 0 {
			continue
		}
		refs := scanPCRelativeRefs(pb.arch, code, baseVA)
		var fnIDs []stringHit
		var fnSecs []stringHit
		for _, r := range refs {
			if h, ok := idByVA[r.targetVA]; ok {
				fnIDs = append(fnIDs, h)
			}
			if h, ok := secByVA[r.targetVA]; ok {
				fnSecs = append(fnSecs, h)
			}
		}
		if len(fnIDs) > 0 && len(fnSecs) > 0 {
			key := fnIDs[0].val + "|" + fnSecs[0].val
			if scores[key] == nil {
				scores[key] = &pairScore{cid: fnIDs[0].val, sec: fnSecs[0].val}
			}
			scores[key].hits++
		}
	}

	if len(scores) == 0 {
		return "", "", false
	}
	var best *pairScore
	for _, sc := range scores {
		if best == nil || sc.hits > best.hits {
			best = sc
		}
	}
	return best.cid, best.sec, true
}

func matchesConsumerFuncHint(name string) bool {
	for _, h := range consumerFuncHints {
		if strings.Contains(name, h) {
			return true
		}
	}
	return false
}

func matchByCodeWindow(pb *parsedBinary, idByVA, secByVA map[uint64]stringHit, aicodeSet, nonConsSet map[uint64]struct{}) (string, string, bool) {
	type refEvent struct {
		pc       uint64
		kind     int // 1=id, 2=sec, 3=aicode, 4=noncons
		val      string
		targetVA uint64
	}
	var events []refEvent
	for _, sec := range pb.sections {
		if !sec.isText || len(sec.data) == 0 {
			continue
		}
		refs := scanPCRelativeRefs(pb.arch, sec.data, sec.va)
		for _, r := range refs {
			if h, ok := idByVA[r.targetVA]; ok {
				events = append(events, refEvent{pc: r.pc, kind: 1, val: h.val, targetVA: r.targetVA})
			} else if h, ok := secByVA[r.targetVA]; ok {
				events = append(events, refEvent{pc: r.pc, kind: 2, val: h.val, targetVA: r.targetVA})
			} else if _, ok := aicodeSet[r.targetVA]; ok {
				events = append(events, refEvent{pc: r.pc, kind: 3, targetVA: r.targetVA})
			} else if _, ok := nonConsSet[r.targetVA]; ok {
				events = append(events, refEvent{pc: r.pc, kind: 4, targetVA: r.targetVA})
			}
		}
	}
	if len(events) == 0 {
		return "", "", false
	}
	sort.Slice(events, func(i, j int) bool { return events[i].pc < events[j].pc })

	type candidatePair struct {
		cid   string
		sec   string
		score int
	}
	pairScores := make(map[string]*candidatePair)

	for i, ev := range events {
		if ev.kind != 1 {
			continue
		}
		for j := 0; j < len(events); j++ {
			if i == j {
				continue
			}
			other := events[j]
			if other.kind != 2 {
				continue
			}
			dist := absDiffU64(ev.pc, other.pc)
			if dist > 512 {
				continue
			}
			score := 10
			// 检查 ±4096 字节内是否有 aicode 或 nonConsumer 引用
			for k := 0; k < len(events); k++ {
				ctxEv := events[k]
				if absDiffU64(ev.pc, ctxEv.pc) > 4096 {
					continue
				}
				if ctxEv.kind == 3 {
					score += 50
				} else if ctxEv.kind == 4 {
					score -= 100
				}
			}
			key := ev.val + "|" + other.val
			cp := pairScores[key]
			if cp == nil {
				cp = &candidatePair{cid: ev.val, sec: other.val}
				pairScores[key] = cp
			}
			if score > cp.score {
				cp.score = score
			}
		}
	}

	var best *candidatePair
	for _, cp := range pairScores {
		if best == nil || cp.score > best.score {
			best = cp
		}
	}
	if best == nil || best.score < 0 {
		return "", "", false
	}
	return best.cid, best.sec, true
}

type pcRelRef struct {
	pc       uint64
	targetVA uint64
}

func scanPCRelativeRefs(arch string, code []byte, baseVA uint64) []pcRelRef {
	switch arch {
	case "amd64":
		var out []pcRelRef
		// 匹配常见 x86_64 LEA reg, [rip + disp32]: REX (0x48|0x4c), 0x8d, ModRM (mod=00, rm=101 -> (b & 0xc7) == 0x05)
		for i := 0; i+7 <= len(code); i++ {
			rex := code[i]
			if rex != 0x48 && rex != 0x4c {
				continue
			}
			if code[i+1] != 0x8d {
				continue
			}
			modrm := code[i+2]
			if (modrm & 0xc7) != 0x05 {
				continue
			}
			disp := int32(binary.LittleEndian.Uint32(code[i+3 : i+7]))
			nextRIP := baseVA + uint64(i+7)
			target := uint64(int64(nextRIP) + int64(disp))
			out = append(out, pcRelRef{pc: baseVA + uint64(i), targetVA: target})
		}
		return out

	case "arm64":
		var out []pcRelRef
		// 匹配 ARM64 ADRP Xd, page + ADD Xd, Xd, #imm12
		for i := 0; i+8 <= len(code); i += 4 {
			insn1 := binary.LittleEndian.Uint32(code[i : i+4])
			// ADRP: bit 31 = 1, bits 28..24 = 10000 -> (insn & 0x9f000000) == 0x90000000
			if (insn1 & 0x9f000000) != 0x90000000 {
				continue
			}
			rd := insn1 & 0x1f
			immlo := (insn1 >> 29) & 0x3
			immhi := (insn1 >> 5) & 0x7ffff
			imm21 := int64((immhi << 2) | immlo)
			if (imm21 & (1 << 20)) != 0 {
				imm21 |= ^int64((1 << 21) - 1)
			}
			pc := baseVA + uint64(i)
			page := (pc & ^uint64(0xfff)) + uint64(imm21<<12)

			insn2 := binary.LittleEndian.Uint32(code[i+4 : i+8])
			// ADD (immediate 64-bit): bits 31..22 = 1001000100 -> (insn & 0xffc00000) == 0x91000000
			if (insn2 & 0xff800000) == 0x91000000 {
				rn := (insn2 >> 5) & 0x1f
				rd2 := insn2 & 0x1f
				if rn == rd && rd2 == rd {
					imm12 := uint64((insn2 >> 10) & 0xfff)
					shift := (insn2 >> 22) & 0x3
					if shift == 1 {
						imm12 <<= 12
					}
					out = append(out, pcRelRef{pc: pc, targetVA: page + imm12})
				}
			}
		}
		return out
	}
	return nil
}

func sliceCodeRange(pb *parsedBinary, entry, end uint64) ([]byte, uint64) {
	if end <= entry {
		return nil, 0
	}
	for _, sec := range pb.sections {
		if !sec.isText {
			continue
		}
		secEnd := sec.va + uint64(len(sec.data))
		if entry >= sec.va && entry < secEnd {
			startOff := entry - sec.va
			endOff := end - sec.va
			if endOff > uint64(len(sec.data)) {
				endOff = uint64(len(sec.data))
			}
			return sec.data[startOff:endOff], entry
		}
	}
	return nil, 0
}

func loadBinarySections(path string) (*parsedBinary, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var magic [4]byte
	if _, err := f.ReadAt(magic[:], 0); err != nil {
		return nil, err
	}

	// PE ("MZ")
	if magic[0] == 'M' && magic[1] == 'Z' {
		pef, pErr := pe.NewFile(f)
		if pErr != nil {
			return nil, pErr
		}
		defer pef.Close()
		var imageBase uint64
		switch oh := pef.OptionalHeader.(type) {
		case *pe.OptionalHeader64:
			imageBase = oh.ImageBase
		case *pe.OptionalHeader32:
			imageBase = uint64(oh.ImageBase)
		}
		arch := ""
		switch pef.Machine {
		case pe.IMAGE_FILE_MACHINE_AMD64:
			arch = "amd64"
		case pe.IMAGE_FILE_MACHINE_ARM64:
			arch = "arm64"
		}
		pb := &parsedBinary{arch: arch, sourcePath: path}
		var fallbackTextStart uint64
		for _, sec := range pef.Sections {
			isText := sec.Name == ".text" || (sec.Characteristics&pe.IMAGE_SCN_MEM_EXECUTE) != 0
			isData := sec.Name == ".rdata" || sec.Name == ".rodata" || sec.Name == ".data"
			if !isText && !isData {
				continue
			}
			data, dErr := sec.Data()
			if dErr != nil {
				continue
			}
			va := imageBase + uint64(sec.VirtualAddress)
			if sec.Name == ".text" && pb.textStart == 0 {
				pb.textStart = va
			} else if isText && fallbackTextStart == 0 {
				fallbackTextStart = va
			}
			pb.sections = append(pb.sections, sectionSlice{
				name:   sec.Name,
				va:     va,
				data:   data,
				isText: isText,
				isData: isData,
			})
			if sec.Name == ".rdata" {
				if ptab := extractGoPCLnTabFromBytes(data); len(ptab) > 0 {
					pb.pclntab = ptab
				}
			}
		}
		if pb.textStart == 0 {
			pb.textStart = fallbackTextStart
		}
		return pb, nil
	}

	// ELF ("\x7fELF")
	if magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F' {
		ef, eErr := elf.NewFile(f)
		if eErr != nil {
			return nil, eErr
		}
		defer ef.Close()
		arch := ""
		switch ef.Machine {
		case elf.EM_X86_64:
			arch = "amd64"
		case elf.EM_AARCH64:
			arch = "arm64"
		}
		pb := &parsedBinary{arch: arch, sourcePath: path}
		var fallbackTextStart uint64
		for _, sec := range ef.Sections {
			if sec.Type == elf.SHT_NOBITS {
				continue
			}
			isText := sec.Name == ".text" || (sec.Flags&elf.SHF_EXECINSTR) != 0
			isData := sec.Name == ".rodata" || sec.Name == ".data" || sec.Name == ".gopclntab"
			if sec.Name == ".gopclntab" {
				if data, dErr := sec.Data(); dErr == nil {
					pb.pclntab = data
				}
			}
			if sec.Name == ".gosymtab" {
				if data, dErr := sec.Data(); dErr == nil {
					pb.symtab = data
				}
			}
			if !isText && !isData {
				continue
			}
			data, dErr := sec.Data()
			if dErr != nil {
				continue
			}
			if sec.Name == ".text" && pb.textStart == 0 {
				pb.textStart = sec.Addr
			} else if isText && fallbackTextStart == 0 {
				fallbackTextStart = sec.Addr
			}
			pb.sections = append(pb.sections, sectionSlice{
				name:   sec.Name,
				va:     sec.Addr,
				data:   data,
				isText: isText,
				isData: isData,
			})
		}
		if pb.textStart == 0 {
			pb.textStart = fallbackTextStart
		}
		return pb, nil
	}

	// Mach-O (含 Universal Fat Binary)
	var mf *macho.File
	if fat, fatErr := macho.NewFatFile(f); fatErr == nil {
		defer fat.Close()
		for _, arch := range fat.Arches {
			if (runtime.GOARCH == "arm64" && arch.Cpu == macho.CpuArm64) ||
				(runtime.GOARCH == "amd64" && arch.Cpu == macho.CpuAmd64) {
				mf = arch.File
				break
			}
		}
		if mf == nil && len(fat.Arches) > 0 {
			mf = fat.Arches[0].File
		}
	} else {
		var mErr error
		mf, mErr = macho.NewFile(f)
		if mErr != nil {
			return nil, mErr
		}
		defer mf.Close()
	}

	if mf == nil {
		return nil, errors.New("unsupported binary format")
	}
	arch := ""
	switch mf.Cpu {
	case macho.CpuAmd64:
		arch = "amd64"
	case macho.CpuArm64:
		arch = "arm64"
	}
	pb := &parsedBinary{arch: arch, sourcePath: path}
	for _, sec := range mf.Sections {
		isText := sec.Name == "__text"
		isData := sec.Name == "__rodata" || sec.Name == "__const" || sec.Name == "__cstring" || sec.Name == "__gopclntab"
		if sec.Name == "__gopclntab" {
			if data, dErr := sec.Data(); dErr == nil {
				pb.pclntab = data
			}
		}
		if sec.Name == "__gosymtab" {
			if data, dErr := sec.Data(); dErr == nil {
				pb.symtab = data
			}
		}
		if !isText && !isData {
			continue
		}
		data, dErr := sec.Data()
		if dErr != nil {
			continue
		}
		if isText && pb.textStart == 0 {
			pb.textStart = sec.Addr
		}
		pb.sections = append(pb.sections, sectionSlice{
			name:   sec.Name,
			va:     sec.Addr,
			data:   data,
			isText: isText,
			isData: isData,
		})
	}
	return pb, nil
}

// extractGoPCLnTabFromBytes 在 Windows PE .rdata 中定位 Go 1.20+ .gopclntab 头部魔数 (0xfffffff1 / 0xfffffff0)。
func extractGoPCLnTabFromBytes(data []byte) []byte {
	// Go 1.20+ pclntab magic: f1 ff ff ff 00 00 (LE uint32 = 0xfffffff1, pad=0, minLC=1/4, ptrSize=8)
	magics := [][]byte{
		{0xf1, 0xff, 0xff, 0xff, 0x00, 0x00},
		{0xf0, 0xff, 0xff, 0xff, 0x00, 0x00},
	}
	for _, m := range magics {
		idx := 0
		for idx < len(data) {
			pos := bytes.Index(data[idx:], m)
			if pos < 0 {
				break
			}
			abs := idx + pos
			if abs+8 <= len(data) && (data[abs+6] == 1 || data[abs+6] == 4) && (data[abs+7] == 4 || data[abs+7] == 8) {
				return data[abs:]
			}
			idx = abs + 4
		}
	}
	return nil
}

func findAllBytes(haystack, needle []byte) []int {
	if len(needle) == 0 || len(haystack) < len(needle) {
		return nil
	}
	var out []int
	off := 0
	for off <= len(haystack)-len(needle) {
		idx := bytes.Index(haystack[off:], needle)
		if idx < 0 {
			break
		}
		out = append(out, off+idx)
		off += idx + len(needle)
	}
	return out
}

func dedupStringHits(hits []stringHit) []stringHit {
	if len(hits) <= 1 {
		return hits
	}
	seen := make(map[string]struct{}, len(hits))
	out := make([]stringHit, 0, len(hits))
	for _, h := range hits {
		if _, ok := seen[h.val]; ok {
			continue
		}
		seen[h.val] = struct{}{}
		out = append(out, h)
	}
	return out
}

func closestHit(hits []stringHit, anchors []uint64) stringHit {
	best := hits[0]
	bestDist := ^uint64(0)
	for _, h := range hits {
		for _, a := range anchors {
			if d := absDiffU64(h.va, a); d < bestDist {
				bestDist = d
				best = h
			}
		}
	}
	return best
}

func absDiffU64(a, b uint64) uint64 {
	if a >= b {
		return a - b
	}
	return b - a
}
