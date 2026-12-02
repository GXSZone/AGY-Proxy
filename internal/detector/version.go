package detector

import (
	"debug/pe"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	peResourceTypeVersion  = 16
	vsFixedFileInfoSig     = 0xFEEF04BD
	maxPEVersionResBytes   = 1024 * 1024
	maxAsarHeaderBytes     = 4 * 1024 * 1024
	maxAsarPackageJSONSize = 1024 * 1024
)

// extractPEVersion 只读解析 PE 文件 .rsrc 节中的 VS_VERSIONINFO（优先 StringFileInfo，回退 VS_FIXEDFILEINFO）。
func extractPEVersion(exePath string) (string, error) {
	f, err := pe.Open(exePath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	rsrc := f.Section(".rsrc")
	if rsrc == nil {
		return "", errors.New("no .rsrc section")
	}
	rsrcData, err := rsrc.Data()
	if err != nil {
		return "", err
	}

	rawVer, err := findRTVersionResource(rsrcData, rsrc.VirtualAddress)
	if err != nil {
		return "", err
	}
	return parseVSVersionInfo(rawVer)
}

func findRTVersionResource(rsrc []byte, rsrcVA uint32) ([]byte, error) {
	if len(rsrc) < 16 {
		return nil, errors.New("truncated .rsrc directory")
	}

	// Level 1: 查找 Type = 16 (RT_VERSION)
	typeDirOff, isDir, ok := findResourceEntry(rsrc, 0, peResourceTypeVersion)
	if !ok || !isDir {
		return nil, errors.New("RT_VERSION not found")
	}

	// Level 2: 取首个 Name/ID 入口
	nameDirOff, isDir, ok := firstResourceEntry(rsrc, typeDirOff)
	if !ok || !isDir {
		return nil, errors.New("RT_VERSION name entry not found")
	}

	// Level 3: 取首个 Language Data 入口
	dataEntryOff, isDir, ok := firstResourceEntry(rsrc, nameDirOff)
	if !ok || isDir {
		return nil, errors.New("RT_VERSION language entry not found")
	}
	if int(dataEntryOff)+16 > len(rsrc) {
		return nil, errors.New("truncated resource data entry")
	}

	dataRVA := binary.LittleEndian.Uint32(rsrc[dataEntryOff : dataEntryOff+4])
	dataSize := binary.LittleEndian.Uint32(rsrc[dataEntryOff+4 : dataEntryOff+8])
	if dataSize == 0 || dataSize > maxPEVersionResBytes {
		return nil, fmt.Errorf("unexpected version resource size: %d", dataSize)
	}
	if dataRVA < rsrcVA {
		return nil, errors.New("version resource RVA precedes .rsrc")
	}
	start := int(dataRVA - rsrcVA)
	end := start + int(dataSize)
	if start < 0 || end > len(rsrc) {
		return nil, errors.New("version resource out of .rsrc bounds")
	}
	return rsrc[start:end], nil
}

func findResourceEntry(rsrc []byte, dirOff uint32, targetID uint32) (uint32, bool, bool) {
	off := int(dirOff)
	if off < 0 || off+16 > len(rsrc) {
		return 0, false, false
	}
	numNamed := int(binary.LittleEndian.Uint16(rsrc[off+12 : off+14]))
	numID := int(binary.LittleEndian.Uint16(rsrc[off+14 : off+16]))
	entriesStart := off + 16 + numNamed*8
	for i := 0; i < numID; i++ {
		eOff := entriesStart + i*8
		if eOff+8 > len(rsrc) {
			break
		}
		id := binary.LittleEndian.Uint32(rsrc[eOff : eOff+4])
		val := binary.LittleEndian.Uint32(rsrc[eOff+4 : eOff+8])
		if id == targetID {
			isDir := val&0x80000000 != 0
			return val & 0x7FFFFFFF, isDir, true
		}
	}
	return 0, false, false
}

func firstResourceEntry(rsrc []byte, dirOff uint32) (uint32, bool, bool) {
	off := int(dirOff)
	if off < 0 || off+16 > len(rsrc) {
		return 0, false, false
	}
	numNamed := int(binary.LittleEndian.Uint16(rsrc[off+12 : off+14]))
	numID := int(binary.LittleEndian.Uint16(rsrc[off+14 : off+16]))
	if numNamed+numID == 0 {
		return 0, false, false
	}
	eOff := off + 16
	if eOff+8 > len(rsrc) {
		return 0, false, false
	}
	val := binary.LittleEndian.Uint32(rsrc[eOff+4 : eOff+8])
	return val & 0x7FFFFFFF, val&0x80000000 != 0, true
}

func parseVSVersionInfo(data []byte) (string, error) {
	rootLen, rootValLen, _, key, valOff, childrenOff, ok := parseVersionNode(data, 0)
	if !ok || key != "VS_VERSION_INFO" {
		return "", errors.New("invalid VS_VERSION_INFO root")
	}

	var fixedVer string
	if rootValLen >= 52 && valOff+52 <= len(data) {
		sig := binary.LittleEndian.Uint32(data[valOff : valOff+4])
		if sig == vsFixedFileInfoSig {
			prodMS := binary.LittleEndian.Uint32(data[valOff+16 : valOff+20])
			prodLS := binary.LittleEndian.Uint32(data[valOff+20 : valOff+24])
			fileMS := binary.LittleEndian.Uint32(data[valOff+8 : valOff+12])
			fileLS := binary.LittleEndian.Uint32(data[valOff+12 : valOff+16])
			if prodMS != 0 || prodLS != 0 {
				fixedVer = formatFixedVersion(prodMS, prodLS)
			} else if fileMS != 0 || fileLS != 0 {
				fixedVer = formatFixedVersion(fileMS, fileLS)
			}
		}
	}

	var productVer, fileVer string
	pos := childrenOff
	limit := min(rootLen, len(data))
	for pos < limit {
		cLen, _, _, cKey, _, cChildOff, ok := parseVersionNode(data, pos)
		if !ok || cLen == 0 {
			break
		}
		if cKey == "StringFileInfo" {
			tableLimit := min(pos+cLen, limit)
			tPos := cChildOff
			for tPos < tableLimit {
				tLen, _, _, _, _, tChildOff, ok := parseVersionNode(data, tPos)
				if !ok || tLen == 0 {
					break
				}
				strLimit := min(tPos+tLen, tableLimit)
				sPos := tChildOff
				for sPos < strLimit {
					sLen, sValLen, sType, sKey, sValOff, _, ok := parseVersionNode(data, sPos)
					if !ok || sLen == 0 {
						break
					}
					if sType == 1 && sValLen > 0 {
						valEnd := min(sValOff+sValLen*2, strLimit)
						if sValOff < valEnd {
							val := strings.TrimSpace(decodeUTF16LE(data[sValOff:valEnd]))
							if sKey == "ProductVersion" && val != "" && productVer == "" {
								productVer = val
							} else if sKey == "FileVersion" && val != "" && fileVer == "" {
								fileVer = val
							}
						}
					}
					sPos = align4(sPos + sLen)
				}
				tPos = align4(tPos + tLen)
			}
		}
		pos = align4(pos + cLen)
	}

	if productVer != "" {
		return productVer, nil
	}
	if fileVer != "" {
		return fileVer, nil
	}
	if fixedVer != "" {
		return fixedVer, nil
	}
	return "", errors.New("no version fields found in VS_VERSIONINFO")
}

func parseVersionNode(data []byte, off int) (length, valLen, valType int, key string, valOff, childrenOff int, ok bool) {
	if off < 0 || off+6 > len(data) {
		return 0, 0, 0, "", 0, 0, false
	}
	length = int(binary.LittleEndian.Uint16(data[off : off+2]))
	valLen = int(binary.LittleEndian.Uint16(data[off+2 : off+4]))
	valType = int(binary.LittleEndian.Uint16(data[off+4 : off+6]))
	if length < 6 || off+length > len(data) {
		return 0, 0, 0, "", 0, 0, false
	}

	var units []uint16
	p := off + 6
	for p+1 < off+length {
		u := binary.LittleEndian.Uint16(data[p : p+2])
		p += 2
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	key = string(utf16.Decode(units))
	valOff = align4(p)
	valBytes := valLen
	if valType == 1 {
		valBytes = valLen * 2
	}
	childrenOff = align4(valOff + valBytes)
	if childrenOff > off+length {
		childrenOff = off + length
	}
	return length, valLen, valType, key, valOff, childrenOff, true
}

func align4(v int) int {
	return (v + 3) &^ 3
}

func formatFixedVersion(ms, ls uint32) string {
	major := ms >> 16
	minor := ms & 0xFFFF
	patch := ls >> 16
	build := ls & 0xFFFF
	if build == 0 {
		return fmt.Sprintf("%d.%d.%d", major, minor, patch)
	}
	return fmt.Sprintf("%d.%d.%d.%d", major, minor, patch, build)
}

func readProductJSONVersion(productJSONPath string) (string, error) {
	data, err := os.ReadFile(productJSONPath)
	if err != nil {
		return "", err
	}
	return parseProductJSONBytes(data)
}

func parseProductJSONBytes(data []byte) (string, error) {
	var doc struct {
		IDEVersion string `json:"ideVersion"`
		Version    string `json:"version"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", err
	}
	if v := strings.TrimSpace(doc.IDEVersion); v != "" {
		return v, nil
	}
	if v := strings.TrimSpace(doc.Version); v != "" {
		return v, nil
	}
	return "", errors.New("no version field in product.json")
}

func readAgyVersionJSON(versionJSONPath string) (string, error) {
	data, err := os.ReadFile(versionJSONPath)
	if err != nil {
		return "", err
	}
	return parseAgyVersionJSONBytes(data)
}

func parseAgyVersionJSONBytes(data []byte) (string, error) {
	var doc struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", err
	}
	if v := strings.TrimSpace(doc.Version); v != "" {
		return v, nil
	}
	return "", errors.New("no version field in agy.version.json")
}

// readAsarPackageVersion 只读解析 Electron app.asar 头部索引并读取 package.json 的 version。
func readAsarPackageVersion(asarPath string) (string, error) {
	f, err := os.Open(asarPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	return parseAsarPackageVersion(f)
}

func parseAsarPackageVersion(r io.ReadSeeker) (string, error) {
	var hdr [16]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", err
	}
	headerPickleSize := binary.LittleEndian.Uint32(hdr[4:8])
	jsonLen := binary.LittleEndian.Uint32(hdr[12:16])
	if jsonLen == 0 || jsonLen > maxAsarHeaderBytes || headerPickleSize < 8 {
		return "", fmt.Errorf("invalid asar header size: pickle=%d json=%d", headerPickleSize, jsonLen)
	}

	jsonBuf := make([]byte, jsonLen)
	if _, err := io.ReadFull(r, jsonBuf); err != nil {
		return "", err
	}

	var index struct {
		Files map[string]struct {
			Size   int64  `json:"size"`
			Offset string `json:"offset"`
		} `json:"files"`
	}
	if err := json.Unmarshal(jsonBuf, &index); err != nil {
		return "", err
	}
	pkgEntry, ok := index.Files["package.json"]
	if !ok {
		return "", errors.New("package.json not found in asar")
	}
	if pkgEntry.Size <= 0 || pkgEntry.Size > maxAsarPackageJSONSize {
		return "", fmt.Errorf("unexpected package.json size: %d", pkgEntry.Size)
	}
	relOff, err := strconv.ParseInt(pkgEntry.Offset, 10, 64)
	if err != nil || relOff < 0 {
		return "", fmt.Errorf("invalid package.json offset %q", pkgEntry.Offset)
	}

	dataBase := int64(8) + int64(headerPickleSize)
	if _, err := r.Seek(dataBase+relOff, io.SeekStart); err != nil {
		return "", err
	}
	pkgBuf := make([]byte, pkgEntry.Size)
	if _, err := io.ReadFull(r, pkgBuf); err != nil {
		return "", err
	}

	var pkg struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(pkgBuf, &pkg); err != nil {
		return "", err
	}
	if v := strings.TrimSpace(pkg.Version); v != "" {
		return v, nil
	}
	return "", errors.New("package.json missing version")
}

// resolveVersionForDesktop 绝不读取根目录 `version` 文件（其为 Electron 包装版本）。
func resolveVersionForDesktop(exePath, installDir, regDisplayVer string) string {
	return resolveDesktopVersionOS(exePath, installDir, regDisplayVer)
}
