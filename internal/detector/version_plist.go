package detector

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

const maxInfoPlistBytes = 1024 * 1024

// ErrBinaryPlist 表示输入为 Apple 二进制 plist (bplist00)，需要系统 plutil 转换为 XML1 后再解析。
var ErrBinaryPlist = errors.New("binary plist (bplist00) format")

// InfoPlist 保存从 macOS Contents/Info.plist XML 提取的最小关键字段。
type InfoPlist struct {
	CFBundleIdentifier         string
	CFBundleExecutable         string
	CFBundleShortVersionString string
	CFBundleVersion            string
}

// BestVersion 返回展示版本（优先 CFBundleShortVersionString，回退 CFBundleVersion）。
func (p *InfoPlist) BestVersion() string {
	if p == nil {
		return ""
	}
	if v := strings.TrimSpace(p.CFBundleShortVersionString); v != "" {
		return v
	}
	return strings.TrimSpace(p.CFBundleVersion)
}

// ParseInfoPlist 纯 Go 解析 macOS XML 格式 Info.plist（无外部工具、无 CGO 依赖）。
func ParseInfoPlist(r io.Reader) (*InfoPlist, error) {
	if r == nil {
		return nil, errors.New("nil Info.plist reader")
	}
	data, err := io.ReadAll(io.LimitReader(r, maxInfoPlistBytes))
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(data, []byte("bplist00")) || bytes.HasPrefix(data, []byte("bplist")) {
		return nil, ErrBinaryPlist
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("empty Info.plist")
	}

	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false

	var (
		out         InfoPlist
		dictDepth   int
		pendingKey  string
		inKey       bool
		inStringVal bool
		foundDict   bool
		textBuf     strings.Builder
	)

	for {
		tok, tokErr := dec.Token()
		if tokErr == io.EOF {
			break
		}
		if tokErr != nil {
			return nil, tokErr
		}

		switch t := tok.(type) {
		case xml.StartElement:
			name := strings.ToLower(t.Name.Local)
			switch name {
			case "dict":
				dictDepth++
				if dictDepth == 1 {
					foundDict = true
				}
				if dictDepth > 1 {
					pendingKey = ""
				}
			case "key":
				if dictDepth == 1 {
					inKey = true
					textBuf.Reset()
				}
			case "string":
				if dictDepth == 1 && pendingKey != "" {
					inStringVal = true
					textBuf.Reset()
				}
			default:
				if dictDepth == 1 && pendingKey != "" {
					// 非 <string> 类型值，清空 pendingKey 防止错位绑定
					pendingKey = ""
				}
			}
		case xml.CharData:
			if inKey || inStringVal {
				textBuf.Write(t)
			}
		case xml.EndElement:
			name := strings.ToLower(t.Name.Local)
			switch name {
			case "dict":
				if dictDepth > 0 {
					dictDepth--
				}
				pendingKey = ""
			case "key":
				if inKey {
					pendingKey = strings.TrimSpace(textBuf.String())
					inKey = false
				}
			case "string":
				if inStringVal {
					val := strings.TrimSpace(textBuf.String())
					switch pendingKey {
					case "CFBundleIdentifier":
						out.CFBundleIdentifier = val
					case "CFBundleExecutable":
						out.CFBundleExecutable = val
					case "CFBundleShortVersionString":
						out.CFBundleShortVersionString = val
					case "CFBundleVersion":
						out.CFBundleVersion = val
					}
					pendingKey = ""
					inStringVal = false
				}
			}
		}
	}

	if !foundDict {
		return nil, errors.New("invalid Info.plist: missing root <dict>")
	}
	return &out, nil
}
