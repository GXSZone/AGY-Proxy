package proxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

func sendSOCKS5Reply(w io.Writer, rep byte, bindAddr net.Addr) {
	ip4 := net.IPv4zero.To4()
	var port uint16
	if ta, ok := bindAddr.(*net.TCPAddr); ok && ta != nil {
		if v4 := ta.IP.To4(); v4 != nil {
			ip4 = v4
		}
		if ta.Port > 0 && ta.Port <= 65535 {
			port = uint16(ta.Port)
		}
	}
	pkt := [10]byte{0x05, rep, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(port >> 8), byte(port)}
	_, _ = w.Write(pkt[:])
}

func (g *Gateway) handleSOCKS5(ctx context.Context, pc *peekConn, start time.Time) {
	up := g.Upstream()
	var targetAddr string

	// 1. Greeting: [VER, NMETHODS]
	var hdr [2]byte
	if _, err := io.ReadFull(pc, hdr[:]); err != nil {
		g.recordEvent("socks5", targetAddr, start, 0, 0, fmt.Errorf("read socks5 greeting: %w", err), up)
		return
	}
	if hdr[0] != 0x05 || hdr[1] == 0 {
		g.recordEvent("socks5", targetAddr, start, 0, 0, &UpstreamError{
			Kind: ErrKindProtocol,
			Msg:  fmt.Sprintf("invalid socks5 greeting ver=0x%02x nmethods=%d", hdr[0], hdr[1]),
		}, up)
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(pc, methods); err != nil {
		g.recordEvent("socks5", targetAddr, start, 0, 0, fmt.Errorf("read socks5 methods: %w", err), up)
		return
	}

	hasNoAuth := false
	for _, m := range methods {
		if m == 0x00 {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = pc.Write([]byte{0x05, 0xFF})
		g.recordEvent("socks5", targetAddr, start, 0, 0, &UpstreamError{
			Kind: ErrKindProtocol,
			Msg:  "socks5 client offered no acceptable authentication method (only 0x00 NoAuth supported)",
		}, up)
		return
	}
	if _, err := pc.Write([]byte{0x05, 0x00}); err != nil {
		g.recordEvent("socks5", targetAddr, start, 0, 0, fmt.Errorf("write socks5 method choice: %w", err), up)
		return
	}

	// 2. Request: [VER, CMD, RSV, ATYP]
	var reqHdr [4]byte
	if _, err := io.ReadFull(pc, reqHdr[:]); err != nil {
		g.recordEvent("socks5", targetAddr, start, 0, 0, fmt.Errorf("read socks5 request header: %w", err), up)
		return
	}
	if reqHdr[0] != 0x05 {
		sendSOCKS5Reply(pc, 0x01, nil)
		g.recordEvent("socks5", targetAddr, start, 0, 0, &UpstreamError{
			Kind: ErrKindProtocol,
			Msg:  fmt.Sprintf("invalid socks5 request version 0x%02x", reqHdr[0]),
		}, up)
		return
	}

	// 仅支持 CONNECT (0x01)，拒绝 BIND/UDP 等非 CONNECT 命令
	if reqHdr[1] != 0x01 {
		sendSOCKS5Reply(pc, 0x07, nil)
		g.recordEvent("socks5", targetAddr, start, 0, 0, &UpstreamError{
			Kind: ErrKindBadRequest,
			Msg:  fmt.Sprintf("unsupported socks5 command 0x%02x", reqHdr[1]),
		}, up)
		return
	}

	var host string
	switch reqHdr[3] {
	case 0x01:
		var ip4 [4]byte
		if _, err := io.ReadFull(pc, ip4[:]); err != nil {
			g.recordEvent("socks5", targetAddr, start, 0, 0, fmt.Errorf("read socks5 ipv4 addr: %w", err), up)
			return
		}
		host = net.IP(ip4[:]).String()
	case 0x03:
		var dLen [1]byte
		if _, err := io.ReadFull(pc, dLen[:]); err != nil {
			g.recordEvent("socks5", targetAddr, start, 0, 0, fmt.Errorf("read socks5 domain len: %w", err), up)
			return
		}
		if dLen[0] == 0 {
			sendSOCKS5Reply(pc, 0x01, nil)
			g.recordEvent("socks5", targetAddr, start, 0, 0, &UpstreamError{
				Kind: ErrKindBadRequest,
				Msg:  "empty socks5 domain name",
			}, up)
			return
		}
		dom := make([]byte, dLen[0])
		if _, err := io.ReadFull(pc, dom); err != nil {
			g.recordEvent("socks5", targetAddr, start, 0, 0, fmt.Errorf("read socks5 domain: %w", err), up)
			return
		}
		host = string(dom)
	case 0x04:
		var ip6 [16]byte
		if _, err := io.ReadFull(pc, ip6[:]); err != nil {
			g.recordEvent("socks5", targetAddr, start, 0, 0, fmt.Errorf("read socks5 ipv6 addr: %w", err), up)
			return
		}
		host = net.IP(ip6[:]).String()
	default:
		sendSOCKS5Reply(pc, 0x08, nil)
		g.recordEvent("socks5", targetAddr, start, 0, 0, &UpstreamError{
			Kind: ErrKindBadRequest,
			Msg:  fmt.Sprintf("unsupported socks5 address type 0x%02x", reqHdr[3]),
		}, up)
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(pc, portBuf[:]); err != nil {
		g.recordEvent("socks5", targetAddr, start, 0, 0, fmt.Errorf("read socks5 port: %w", err), up)
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	if port == 0 {
		sendSOCKS5Reply(pc, 0x01, nil)
		g.recordEvent("socks5", targetAddr, start, 0, 0, &UpstreamError{
			Kind: ErrKindBadRequest,
			Msg:  "invalid socks5 target port 0",
		}, up)
		return
	}
	targetAddr = net.JoinHostPort(host, strconv.Itoa(int(port)))

	// 清除握手超时，交由 dialUpstreamTunnel 与网关 ctx 控制
	_ = pc.SetReadDeadline(time.Time{})

	// 每次按当前实时上游快照拨号，严禁直连目标
	up = g.Upstream()
	upConn, err := g.dialUpstream(ctx, up, targetAddr)
	if err != nil {
		sendSOCKS5Reply(pc, mapErrorToSOCKS5Rep(err), nil)
		g.recordEvent("socks5", targetAddr, start, 0, 0, err, up)
		return
	}
	if !g.trackConnIfActive(ctx, upConn) {
		_ = upConn.Close()
		g.recordEvent("socks5", targetAddr, start, 0, 0, context.Canceled, up)
		return
	}
	defer func() {
		g.untrackConn(upConn)
		_ = upConn.Close()
	}()

	sendSOCKS5Reply(pc, 0x00, upConn.LocalAddr())

	tx, rx, relayErr := relayBiDirectional(ctx, pc, upConn, g.halfCloseTimeout, g.stats)
	g.recordEvent("socks5", targetAddr, start, tx, rx, relayErr, up)
}
