package detector

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

const (
	lnkHeaderSize        = 0x4C
	lnkFlagHasIDList     = 0x00000001
	lnkFlagHasLinkInfo   = 0x00000002
	lnkFlagHasName       = 0x00000004
	lnkFlagHasRelPath    = 0x00000008
	lnkFlagHasWorkingDir = 0x00000010
	lnkFlagHasArguments  = 0x00000020
	lnkFlagHasIconLoc    = 0x00000040
	lnkFlagIsUnicode     = 0x00000080
	lnkInfoVolLocalBase  = 0x00000001
	lnkExtraEnvDataSig   = 0xA0000001
	maxLnkFileBytes      = 4 * 1024 * 1024
)

var lnkCLSID = [16]byte{
	0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
	0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
}

// ParseLnkTarget 使用纯 Go 解析 Windows MS-SHLLINK (.lnk) 二进制快捷方式目标路径。
// 注意：RelativePath 依据规范相对于 .lnk 文件自身所在目录，而非 WorkingDir。
func ParseLnkTarget(lnkPath string) (string, error) {
	info, err := os.Stat(lnkPath)
	if err != nil {
		return "", err
	}
	if info.IsDir() {
		return "", errors.New("lnk path is a directory")
	}
	if info.Size() > maxLnkFileBytes {
		return "", fmt.Errorf("lnk file too large: %d bytes", info.Size())
	}
	data, err := os.ReadFile(lnkPath)
	if err != nil {
		return "", err
	}
	return parseLnkBytes(lnkPath, data)
}

func parseLnkBytes(lnkPath string, data []byte) (string, error) {
	if len(data) < lnkHeaderSize {
		return "", errors.New("invalid lnk: truncated header")
	}
	if binary.LittleEndian.Uint32(data[0:4]) != lnkHeaderSize {
		return "", errors.New("invalid lnk: bad header size")
	}
	if !bytes.Equal(data[4:20], lnkCLSID[:]) {
		return "", errors.New("invalid lnk: unexpected CLSID")
	}

	flags := binary.LittleEndian.Uint32(data[0x14:0x18])
	offset := lnkHeaderSize

	// 1. 跳过 LinkTargetIDList
	if flags&lnkFlagHasIDList != 0 {
		if offset+2 > len(data) {
			return "", errors.New("invalid lnk: truncated IDList size")
		}
		idListSize := int(binary.LittleEndian.Uint16(data[offset : offset+2]))
		offset += 2 + idListSize
		if offset > len(data) {
			return "", errors.New("invalid lnk: truncated IDList data")
		}
	}

	// 2. 解析 LinkInfo
	var linkInfoPath string
	if flags&lnkFlagHasLinkInfo != 0 {
		if offset+12 > len(data) {
			return "", errors.New("invalid lnk: truncated LinkInfo header")
		}
		linkInfoStart := offset
		linkInfoSize := int(binary.LittleEndian.Uint32(data[linkInfoStart : linkInfoStart+4]))
		linkInfoHeaderSize := int(binary.LittleEndian.Uint32(data[linkInfoStart+4 : linkInfoStart+8]))
		linkInfoFlags := binary.LittleEndian.Uint32(data[linkInfoStart+8 : linkInfoStart+12])
		if linkInfoSize < 12 || linkInfoStart+linkInfoSize > len(data) {
			return "", errors.New("invalid lnk: bad LinkInfo size")
		}
		block := data[linkInfoStart : linkInfoStart+linkInfoSize]
		if linkInfoFlags&lnkInfoVolLocalBase != 0 {
			var basePath, suffix string
			if linkInfoHeaderSize >= 0x24 && len(block) >= 0x24 {
				baseOffUni := int(binary.LittleEndian.Uint32(block[28:32]))
				sufOffUni := int(binary.LittleEndian.Uint32(block[32:36]))
				if baseOffUni >= linkInfoHeaderSize && baseOffUni < len(block) {
					basePath = readNullTermUTF16(block, baseOffUni)
				}
				if sufOffUni >= linkInfoHeaderSize && sufOffUni < len(block) {
					suffix = readNullTermUTF16(block, sufOffUni)
				}
			}
			if basePath == "" && linkInfoHeaderSize >= 0x1C && len(block) >= 0x1C {
				baseOff := int(binary.LittleEndian.Uint32(block[16:20]))
				sufOff := int(binary.LittleEndian.Uint32(block[24:28]))
				if baseOff >= linkInfoHeaderSize && baseOff < len(block) {
					basePath = readNullTermASCII(block, baseOff)
				}
				if sufOff >= linkInfoHeaderSize && sufOff < len(block) {
					suffix = readNullTermASCII(block, sufOff)
				}
			}
			if basePath != "" {
				if suffix != "" {
					linkInfoPath = joinLnkPath(basePath, suffix)
				} else {
					linkInfoPath = basePath
				}
			}
		}
		offset = linkInfoStart + linkInfoSize
	}

	// 3. 解析 StringData
	var relativePath string
	isUnicode := flags&lnkFlagIsUnicode != 0
	stringFlags := []uint32{
		lnkFlagHasName,
		lnkFlagHasRelPath,
		lnkFlagHasWorkingDir,
		lnkFlagHasArguments,
		lnkFlagHasIconLoc,
	}
	for _, f := range stringFlags {
		if flags&f == 0 {
			continue
		}
		if offset+2 > len(data) {
			break
		}
		charCount := int(binary.LittleEndian.Uint16(data[offset : offset+2]))
		offset += 2
		byteCount := charCount
		if isUnicode {
			byteCount *= 2
		}
		if offset+byteCount > len(data) {
			break
		}
		if f == lnkFlagHasRelPath {
			if isUnicode {
				relativePath = decodeUTF16LE(data[offset : offset+byteCount])
			} else {
				relativePath = string(data[offset : offset+byteCount])
			}
		}
		offset += byteCount
	}

	// 4. 解析 ExtraData（优先寻找 EnvironmentVariableDataBlock 0xA0000001）
	var envTargetPath string
	for offset+4 <= len(data) {
		blockSize := int(binary.LittleEndian.Uint32(data[offset : offset+4]))
		if blockSize < 4 || offset+blockSize > len(data) {
			break
		}
		if blockSize >= 8 {
			sig := binary.LittleEndian.Uint32(data[offset+4 : offset+8])
			if sig == lnkExtraEnvDataSig && blockSize >= 788 {
				block := data[offset : offset+blockSize]
				uni := readNullTermUTF16(block[268:788], 0)
				if uni == "" {
					uni = readNullTermASCII(block[8:268], 0)
				}
				if uni != "" {
					envTargetPath = expandEnvVars(uni)
				}
			}
		}
		offset += blockSize
	}

	// 优先级：LinkInfo -> EnvironmentVariableDataBlock -> RelativePath（基准为 .lnk 所在目录）
	if linkInfoPath != "" {
		return filepath.Clean(linkInfoPath), nil
	}
	if envTargetPath != "" {
		return filepath.Clean(envTargetPath), nil
	}
	if relativePath != "" {
		baseDir := filepath.Dir(lnkPath)
		return filepath.Clean(filepath.Join(baseDir, relativePath)), nil
	}
	return "", errors.New("lnk contains no target path")
}

func joinLnkPath(base, suffix string) string {
	base = strings.TrimRight(base, `\/`)
	suffix = strings.TrimLeft(suffix, `\/`)
	if suffix == "" {
		return base
	}
	return base + `\` + suffix
}

func readNullTermASCII(b []byte, offset int) string {
	if offset <= 0 && len(b) == 0 {
		return ""
	}
	if offset < 0 || offset >= len(b) {
		return ""
	}
	sub := b[offset:]
	if idx := bytes.IndexByte(sub, 0); idx >= 0 {
		sub = sub[:idx]
	}
	return string(sub)
}

func readNullTermUTF16(b []byte, offset int) string {
	if offset < 0 || offset+2 > len(b) {
		return ""
	}
	sub := b[offset:]
	var units []uint16
	for i := 0; i+1 < len(sub); i += 2 {
		u := binary.LittleEndian.Uint16(sub[i : i+2])
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	return string(utf16.Decode(units))
}

func decodeUTF16LE(b []byte) string {
	n := len(b) / 2
	units := make([]uint16, 0, n)
	for i := 0; i+1 < len(b); i += 2 {
		u := binary.LittleEndian.Uint16(b[i : i+2])
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	return string(utf16.Decode(units))
}
