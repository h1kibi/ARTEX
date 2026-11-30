package pivot

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const (
	socksVersion      = 0x05
	socksAuthUserPass = 0x02
	socksNoAcceptable = 0xFF

	socksCmdConnect = 0x01

	socksReplySuccess             = 0x00
	socksReplyGeneralFailure      = 0x01
	socksReplyNotAllowed          = 0x02
	socksReplyHostUnreachable     = 0x04
	socksReplyConnectionRefused   = 0x05
	socksReplyCommandNotSupported = 0x07
	socksReplyAddressNotSupported = 0x08
	socksATYPIPv4                 = 0x01
	socksATYPDomain               = 0x03
	socksATYPIPv6                 = 0x04
	socksHandshakeTimeout         = 15 * time.Second
)

// authenticate 执行 RFC 1929 用户名口令协商，只接受 artex 与随机会话口令。
func (rt *sessionRuntime) authenticate(conn net.Conn) bool {
	_ = conn.SetDeadline(time.Now().Add(socksHandshakeTimeout))
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return false
	}
	if header[0] != socksVersion {
		return false
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return false
	}
	supported := false
	for _, method := range methods {
		if method == socksAuthUserPass {
			supported = true
			break
		}
	}
	if !supported {
		_, _ = conn.Write([]byte{socksVersion, socksNoAcceptable})
		rt.rejectAuth()
		return false
	}
	if _, err := conn.Write([]byte{socksVersion, socksAuthUserPass}); err != nil {
		return false
	}
	authHead := make([]byte, 2)
	if _, err := io.ReadFull(conn, authHead); err != nil {
		return false
	}
	if authHead[0] != 0x01 {
		_, _ = conn.Write([]byte{0x01, 0x01})
		rt.rejectAuth()
		return false
	}
	user := make([]byte, int(authHead[1]))
	if _, err := io.ReadFull(conn, user); err != nil {
		return false
	}
	passLen := make([]byte, 1)
	if _, err := io.ReadFull(conn, passLen); err != nil {
		return false
	}
	password := make([]byte, int(passLen[0]))
	if _, err := io.ReadFull(conn, password); err != nil {
		return false
	}
	userOK := subtle.ConstantTimeCompare(user, []byte("artex")) == 1
	passOK := subtle.ConstantTimeCompare(password, []byte(rt.token)) == 1
	if !userOK || !passOK {
		_, _ = conn.Write([]byte{0x01, 0x01})
		rt.rejectAuth()
		return false
	}
	if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
		return false
	}
	_ = conn.SetDeadline(time.Time{})
	return true
}

func (rt *sessionRuntime) rejectAuth() {
	rt.mu.Lock()
	rt.rejectedAuth++
	rt.mu.Unlock()
}

// readConnectRequest 解析 CONNECT 目标。域名保持原始文本，不调用宿主机解析。
func (rt *sessionRuntime) readConnectRequest(conn net.Conn) (string, int, bool) {
	_ = conn.SetDeadline(time.Now().Add(socksHandshakeTimeout))
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", 0, false
	}
	if head[0] != socksVersion {
		return "", 0, false
	}
	if head[1] != socksCmdConnect {
		_ = writeSocksReply(conn, socksReplyCommandNotSupported)
		return "", 0, false
	}
	var host string
	switch head[3] {
	case socksATYPIPv4:
		buf := make([]byte, net.IPv4len)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return "", 0, false
		}
		host = net.IP(buf).String()
	case socksATYPIPv6:
		buf := make([]byte, net.IPv6len)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return "", 0, false
		}
		host = net.IP(buf).String()
	case socksATYPDomain:
		lenBuf := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenBuf); err != nil {
			return "", 0, false
		}
		length := int(lenBuf[0])
		if length == 0 {
			return "", 0, false
		}
		buf := make([]byte, length)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return "", 0, false
		}
		host = string(buf)
	default:
		_ = writeSocksReply(conn, socksReplyAddressNotSupported)
		return "", 0, false
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBuf); err != nil {
		return "", 0, false
	}
	port := int(binary.BigEndian.Uint16(portBuf))
	_ = conn.SetDeadline(time.Time{})
	return host, port, true
}

func writeSocksReply(conn net.Conn, code byte) error {
	_, err := conn.Write([]byte{socksVersion, code, 0x00, socksATYPIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

func socksReplyForError(err error) byte {
	if err == nil {
		return socksReplySuccess
	}
	var refusal *connectionRefusedError
	if errors.As(err, &refusal) {
		return socksReplyConnectionRefused
	}
	return socksReplyHostUnreachable
}

// relay 双向复制并返回上行与下行字节数。
func relay(client, upstream net.Conn) (uint64, uint64) {
	var up, down uint64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(upstream, client)
		up = uint64(n)
		if closer, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = closer.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		n, _ := io.Copy(client, upstream)
		down = uint64(n)
		if closer, ok := client.(interface{ CloseWrite() error }); ok {
			_ = closer.CloseWrite()
		}
	}()
	wg.Wait()
	return up, down
}

// connectionRefusedError 标记远端目标明确拒绝连接。
type connectionRefusedError struct {
	err error
}

func (e *connectionRefusedError) Error() string { return e.err.Error() }
func (e *connectionRefusedError) Unwrap() error { return e.err }
