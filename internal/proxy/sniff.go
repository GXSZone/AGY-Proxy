package proxy

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"time"
)

// peekConn 将 net.Conn 与 bufio.Reader 组合，保留首字节嗅探数据并透传 CloseWrite。
type peekConn struct {
	net.Conn
	br *bufio.Reader
}

func newPeekConn(c net.Conn, bufSize int) *peekConn {
	if bufSize <= 0 {
		bufSize = 4096
	}
	return &peekConn{
		Conn: c,
		br:   bufio.NewReaderSize(c, bufSize),
	}
}

func (p *peekConn) Read(b []byte) (int, error) {
	return p.br.Read(b)
}

func (p *peekConn) CloseWrite() error {
	if cw, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func isHTTPMethodFirstByte(b byte) bool {
	return b >= 'A' && b <= 'Z'
}

func (g *Gateway) handleConn(ctx context.Context, rawConn net.Conn) {
	start := time.Now()
	g.stats.totalConns.Add(1)
	g.stats.activeConns.Add(1)
	defer g.stats.activeConns.Add(-1)

	// 入口即注册网关 ctx 取消联动，保证首字节嗅探与握手读取阶段收到 Stop(ctx) 时毫秒级打断阻塞
	stopCancel := context.AfterFunc(ctx, func() {
		_ = rawConn.Close()
	})
	defer func() {
		stopCancel()
		g.untrackConn(rawConn)
		_ = rawConn.Close()
	}()

	if ctx.Err() != nil {
		return
	}

	pc := newPeekConn(rawConn, 4096)
	_ = pc.SetReadDeadline(time.Now().Add(g.handshakeTimeout))

	first, err := pc.br.Peek(1)
	if err != nil {
		g.recordEvent("unknown", "", start, 0, 0, fmt.Errorf("peek first byte: %w", err), g.Upstream())
		return
	}

	b0 := first[0]
	switch {
	case b0 == 0x05:
		g.handleSOCKS5(ctx, pc, start)
	case isHTTPMethodFirstByte(b0):
		g.handleHTTP(ctx, pc, start)
	default:
		g.recordEvent("unknown", "", start, 0, 0, &UpstreamError{
			Kind: ErrKindProtocol,
			Msg:  fmt.Sprintf("unsupported protocol first byte: 0x%02x", b0),
		}, g.Upstream())
	}
}
