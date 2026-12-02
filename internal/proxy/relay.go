package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

type countingWriter struct {
	w      io.Writer
	global *atomic.Int64
	local  *atomic.Int64
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	if n > 0 {
		if cw.global != nil {
			cw.global.Add(int64(n))
		}
		if cw.local != nil {
			cw.local.Add(int64(n))
		}
	}
	return n, err
}

type countingReader struct {
	r      io.Reader
	global *atomic.Int64
	local  *atomic.Int64
}

func (cr *countingReader) Read(p []byte) (int, error) {
	n, err := cr.r.Read(p)
	if n > 0 {
		if cr.global != nil {
			cr.global.Add(int64(n))
		}
		if cr.local != nil {
			cr.local.Add(int64(n))
		}
	}
	return n, err
}

func closeWriteConn(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

func isBenignTailCloseErr(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "forcibly closed") ||
		strings.Contains(msg, "wsaeconnreset") ||
		strings.Contains(msg, "connection was aborted") ||
		strings.Contains(msg, "aborted by the software") ||
		strings.Contains(msg, "wsaeconnaborted") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "use of closed network connection")
}

const (
	errSideClientRead    = "client_read"
	errSideClientWrite   = "client_write"
	errSideUpstreamRead  = "upstream_read"
	errSideUpstreamWrite = "upstream_write"
)

func copyDirectional(dst io.Writer, src io.Reader, buf []byte, readSide, writeSide string) (error, string) {
	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			nw, ew := dst.Write(buf[0:nr])
			if ew != nil {
				return ew, writeSide
			}
			if nr != nw {
				return io.ErrShortWrite, writeSide
			}
		}
		if er != nil {
			if errors.Is(er, io.EOF) {
				return nil, ""
			}
			return er, readSide
		}
	}
}

// relayBiDirectional 在 clientConn 与 upConn 之间执行全双工零篡改 TCP 透传，
// 完整透传 CloseWrite() 半关闭语义并在 ctx 取消时强制终止以杜绝 goroutine 泄漏。
func relayBiDirectional(
	ctx context.Context,
	clientConn net.Conn,
	upConn net.Conn,
	halfCloseTimeout time.Duration,
	stats *statsTracker,
) (tx int64, rx int64, err error) {
	var txLocal atomic.Int64
	var rxLocal atomic.Int64
	var clientEOF atomic.Bool
	var upstreamEOF atomic.Bool

	var globalSent, globalRecv *atomic.Int64
	if stats != nil {
		globalSent = &stats.bytesSent
		globalRecv = &stats.bytesRecv
	}

	stopCancel := context.AfterFunc(ctx, func() {
		_ = clientConn.Close()
		_ = upConn.Close()
	})
	defer stopCancel()

	var errMu sync.Mutex
	var firstErr error
	var firstErrSide string
	recordErr := func(e error, side string) {
		if e == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = e
			firstErrSide = side
		}
		errMu.Unlock()
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// 方向 1: client -> upstream (tx)
	go func() {
		defer wg.Done()
		bufPtr := relayBufPool.Get().(*[]byte)
		defer relayBufPool.Put(bufPtr)

		cw := &countingWriter{w: upConn, global: globalSent, local: &txLocal}
		copyErr, errSide := copyDirectional(cw, clientConn, *bufPtr, errSideClientRead, errSideUpstreamWrite)
		if copyErr == nil {
			clientEOF.Store(true)
			closeWriteConn(upConn)
			if halfCloseTimeout > 0 {
				_ = upConn.SetReadDeadline(time.Now().Add(halfCloseTimeout))
			}
			return
		}
		recordErr(copyErr, errSide)
		_ = clientConn.Close()
		_ = upConn.Close()
	}()

	// 方向 2: upstream -> client (rx)
	go func() {
		defer wg.Done()
		bufPtr := relayBufPool.Get().(*[]byte)
		defer relayBufPool.Put(bufPtr)

		cw := &countingWriter{w: clientConn, global: globalRecv, local: &rxLocal}
		copyErr, errSide := copyDirectional(cw, upConn, *bufPtr, errSideUpstreamRead, errSideClientWrite)
		if copyErr == nil {
			upstreamEOF.Store(true)
			closeWriteConn(clientConn)
			if halfCloseTimeout > 0 {
				_ = clientConn.SetReadDeadline(time.Now().Add(halfCloseTimeout))
			}
			return
		}
		recordErr(copyErr, errSide)
		_ = upConn.Close()
		_ = clientConn.Close()
	}()

	wg.Wait()
	_ = clientConn.Close()
	_ = upConn.Close()

	tx = txLocal.Load()
	rx = rxLocal.Load()
	_ = clientEOF.Load()

	// 硬性准则：
	// 1. upstream_read 遇错且 upstreamEOF==false（中流 RST 或零响应 RST）绝不豁免；
	// 2. 仅当 upstreamEOF==true，或 rx>0 且首错发生在客户端侧（client_read/client_write 尾部关闭竞态）时，才豁免良性收尾错误。
	if firstErr != nil && ctx.Err() == nil && isBenignTailCloseErr(firstErr) {
		if upstreamEOF.Load() {
			firstErr = nil
		} else if rx > 0 && (firstErrSide == errSideClientRead || firstErrSide == errSideClientWrite) {
			firstErr = nil
		}
	}
	return tx, rx, firstErr
}
