// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
)

// MySQL 客户端/服务端协议（handshake v10、Protocol::41）中代理用到的部分

const (
	clientLongPassword     = 0x00000001
	clientFoundRows        = 0x00000002
	clientLongFlag         = 0x00000004
	clientConnectWithDB    = 0x00000008
	clientNoSchema         = 0x00000010
	clientCompress         = 0x00000020
	clientODBC             = 0x00000040
	clientLocalFiles       = 0x00000080
	clientIgnoreSpace      = 0x00000100
	clientProtocol41       = 0x00000200
	clientInteractive      = 0x00000400
	clientSSL              = 0x00000800
	clientIgnoreSIGPIPE    = 0x00001000
	clientTransactions     = 0x00002000
	clientReserved         = 0x00004000
	clientSecureConn       = 0x00008000
	clientMultiStatements  = 0x00010000
	clientMultiResults     = 0x00020000
	clientPSMultiResults   = 0x00040000
	clientPluginAuth       = 0x00080000
	clientConnectAttrs     = 0x00100000
	clientPluginAuthLenEnc = 0x00200000
	clientSessionTrack     = 0x00800000
	clientDeprecateEOF     = 0x01000000
)

// proxyCaps 代理向客户端声明的能力。去掉了压缩、LOAD DATA LOCAL（会让服务器读取客户端文件）、
// DEPRECATE_EOF / 会话状态跟踪 / 查询属性（改变结果集和 COM_QUERY 的格式），以便逐包解析审计；
// 也不声明、不向上游请求 MULTI_STATEMENTS：一个 COM_QUERY 只能是一条语句，服务器执行的就是代理检查过的那一条。
const proxyCaps = clientLongPassword | clientFoundRows | clientLongFlag | clientConnectWithDB | clientODBC |
	clientIgnoreSpace | clientProtocol41 | clientInteractive | clientIgnoreSIGPIPE | clientTransactions |
	clientReserved | clientSecureConn | clientMultiResults | clientPSMultiResults |
	clientPluginAuth | clientConnectAttrs | clientPluginAuthLenEnc

// relayCaps 客户端与上游必须一致、会影响中继数据格式或语义的能力
const relayCaps = clientLongPassword | clientFoundRows | clientLongFlag | clientODBC | clientIgnoreSpace |
	clientProtocol41 | clientInteractive | clientIgnoreSIGPIPE | clientTransactions | clientReserved |
	clientMultiResults | clientPSMultiResults

const (
	serverStatusAutocommit  = 0x0002
	serverMoreResultsExists = 0x0008
	serverStatusCursor      = 0x0040

	maxFrame = 0xFFFFFF
	// maxCommandBytes 客户端单条命令的长度上限（与 MySQL 默认 max_allowed_packet 一致）
	maxCommandBytes = 64 << 20

	pluginNative      = "mysql_native_password"
	pluginCachingSha2 = "caching_sha2_password"
	pluginClear       = "mysql_clear_password"
	pluginSha256      = "sha256_password"
)

// 命令
const (
	comQuit             = 0x01
	comInitDB           = 0x02
	comQuery            = 0x03
	comFieldList        = 0x04
	comRefresh          = 0x07
	comStatistics       = 0x09
	comProcessInfo      = 0x0a
	comProcessKill      = 0x0c
	comDebug            = 0x0d
	comPing             = 0x0e
	comStmtPrepare      = 0x16
	comStmtExecute      = 0x17
	comStmtSendLongData = 0x18
	comStmtClose        = 0x19
	comStmtReset        = 0x1a
	comSetOption        = 0x1b
	comStmtFetch        = 0x1c
	comResetConnection  = 0x1f
)

// readFrame 读一个物理包，长度超过 limit 时不读取内容直接返回错误。
// 大包按实际到达的数据逐步分配内存，不按包头声明的长度一次分配。
func readFrame(r io.Reader, limit int) (seq byte, payload []byte, err error) {
	var h [4]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := int(uint32(h[0]) | uint32(h[1])<<8 | uint32(h[2])<<16)
	if n > limit {
		return 0, nil, fmt.Errorf("数据包超过上限 %d KB", limit>>10)
	}
	if n <= 64<<10 {
		payload = make([]byte, n)
		if _, err = io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
		return h[3], payload, nil
	}
	var buf bytes.Buffer
	buf.Grow(64 << 10)
	if _, err = io.CopyN(&buf, r, int64(n)); err != nil {
		return 0, nil, err
	}
	return h[3], buf.Bytes(), nil
}

func writeFrame(w io.Writer, seq byte, payload []byte) error {
	buf := make([]byte, 4+len(payload))
	buf[0], buf[1], buf[2], buf[3] = byte(len(payload)), byte(len(payload)>>8), byte(len(payload)>>16), seq
	copy(buf[4:], payload)
	_, err := w.Write(buf)
	return err
}

// readPacket 读一个逻辑包（超过 16MB 时由多个物理包组成），返回最后一个物理包的序号
func readPacket(r io.Reader, limit int) (seq byte, payload []byte, err error) {
	for {
		s, p, err := readFrame(r, limit-len(payload))
		if err != nil {
			return 0, nil, err
		}
		seq = s
		if len(payload)+len(p) > limit {
			return 0, nil, fmt.Errorf("数据包超过上限 %d MB", limit>>20)
		}
		payload = append(payload, p...)
		if len(p) < maxFrame {
			return seq, payload, nil
		}
	}
}

// writePacket 写一个逻辑包，返回下一个序号
func writePacket(w io.Writer, seq byte, payload []byte) (byte, error) {
	for {
		n := min(len(payload), maxFrame)
		if err := writeFrame(w, seq, payload[:n]); err != nil {
			return 0, err
		}
		seq++
		payload = payload[n:]
		if n < maxFrame {
			return seq, nil
		}
	}
}

// forwardPacket 从 src 读一个逻辑包并原样写到 dst（逐个物理包转发，不整体缓存），返回第一个物理包的内容
func forwardPacket(src io.Reader, dst io.Writer) (first []byte, err error) {
	firstFrame := true
	for {
		seq, p, err := readFrame(src, maxFrame)
		if err != nil {
			return nil, err
		}
		if err := writeFrame(dst, seq, p); err != nil {
			return nil, err
		}
		if firstFrame {
			first, firstFrame = p, false
		}
		if len(p) < maxFrame {
			return first, nil
		}
	}
}

// lenEncInt 读长度编码整数，返回值与占用的字节数
func lenEncInt(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	switch b[0] {
	case 0xfb:
		return 0, 1
	case 0xfc:
		if len(b) < 3 {
			return 0, 0
		}
		return uint64(binary.LittleEndian.Uint16(b[1:])), 3
	case 0xfd:
		if len(b) < 4 {
			return 0, 0
		}
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4
	case 0xfe:
		if len(b) < 9 {
			return 0, 0
		}
		return binary.LittleEndian.Uint64(b[1:]), 9
	}
	return uint64(b[0]), 1
}

func appendLenEncInt(b []byte, n uint64) []byte {
	switch {
	case n < 251:
		return append(b, byte(n))
	case n < 1<<16:
		return append(b, 0xfc, byte(n), byte(n>>8))
	case n < 1<<24:
		return append(b, 0xfd, byte(n), byte(n>>8), byte(n>>16))
	}
	b = append(b, 0xfe)
	return binary.LittleEndian.AppendUint64(b, n)
}

// okPacket 解析 OK 包（首字节 0x00 或 0xFE）里的影响行数与状态
func okPacket(p []byte) (affected uint64, status uint16) {
	if len(p) < 1 {
		return 0, 0
	}
	i := 1
	affected, n := lenEncInt(p[i:])
	i += n
	_, n = lenEncInt(p[i:])
	i += n
	if i+2 <= len(p) {
		status = binary.LittleEndian.Uint16(p[i:])
	}
	return affected, status
}

// eofStatus EOF 包（0xFE，长度小于 9）里的状态
func eofStatus(p []byte) uint16 {
	if len(p) >= 5 {
		return binary.LittleEndian.Uint16(p[3:])
	}
	return 0
}

func isEOF(p []byte) bool { return len(p) > 0 && p[0] == 0xfe && len(p) < 9 }

// errPacketMessage ERR 包里的错误信息
func errPacketMessage(p []byte) string {
	if len(p) < 3 {
		return "unknown error"
	}
	code := binary.LittleEndian.Uint16(p[1:])
	msg := p[3:]
	state := ""
	if len(msg) >= 6 && msg[0] == '#' {
		state, msg = string(msg[1:6]), msg[6:]
	}
	if state != "" {
		return fmt.Sprintf("ERROR %d (%s): %s", code, state, msg)
	}
	return fmt.Sprintf("ERROR %d: %s", code, msg)
}

func errPacket(code uint16, state, msg string) []byte {
	p := []byte{0xff, byte(code), byte(code >> 8), '#'}
	p = append(p, state[:5]...)
	return append(p, msg...)
}

func okPayload(status uint16) []byte {
	return []byte{0x00, 0x00, 0x00, byte(status), byte(status >> 8), 0x00, 0x00}
}

// newScramble 20 字节随机数（不含 0 与 '$'，与 MySQL 一致）
func newScramble() []byte {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = b[i]&0x7f | 1
		if b[i] == '$' {
			b[i] = '%'
		}
	}
	return b
}

// scrambleNative mysql_native_password：SHA1(pw) XOR SHA1(nonce + SHA1(SHA1(pw)))
func scrambleNative(nonce []byte, password string) []byte {
	if password == "" {
		return nil
	}
	s1 := sha1.Sum([]byte(password))
	s2 := sha1.Sum(s1[:])
	h := sha1.New()
	h.Write(nonce)
	h.Write(s2[:])
	s3 := h.Sum(nil)
	for i := range s3 {
		s3[i] ^= s1[i]
	}
	return s3
}

// scrambleSha2 caching_sha2_password 快速认证：SHA256(pw) XOR SHA256(SHA256(SHA256(pw)) + nonce)
func scrambleSha2(nonce []byte, password string) []byte {
	if password == "" {
		return nil
	}
	m1 := sha256.Sum256([]byte(password))
	m2 := sha256.Sum256(m1[:])
	h := sha256.New()
	h.Write(m2[:])
	h.Write(nonce)
	m3 := h.Sum(nil)
	for i := range m3 {
		m3[i] ^= m1[i]
	}
	return m3
}

// verifyScramble 常量时间比较客户端的认证数据
func verifyScramble(plugin string, nonce, resp []byte, password string) bool {
	var want []byte
	switch plugin {
	case pluginNative:
		want = scrambleNative(nonce, password)
	case pluginCachingSha2:
		want = scrambleSha2(nonce, password)
	default:
		return false
	}
	return len(want) > 0 && subtle.ConstantTimeCompare(want, resp) == 1
}

// encryptPassword caching_sha2 / sha256_password 在非 TLS 连接上的完整认证：用服务器公钥 RSA-OAEP 加密 (password\0 XOR nonce)
func encryptPassword(pemKey []byte, nonce []byte, password string) ([]byte, error) {
	block, _ := pem.Decode(pemKey)
	if block == nil {
		return nil, errors.New("无法解析服务器公钥")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("服务器公钥不是 RSA 密钥")
	}
	plain := append([]byte(password), 0)
	for i := range plain {
		plain[i] ^= nonce[i%len(nonce)]
	}
	return rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, plain, nil)
}

// mysqlHandshake 服务器的初始握手包
type mysqlHandshake struct {
	version string
	connID  uint32
	caps    uint32
	charset byte
	status  uint16
	nonce   []byte
	plugin  string
}

func parseHandshake(p []byte) (*mysqlHandshake, error) {
	if len(p) < 1 {
		return nil, errors.New("握手包为空")
	}
	if p[0] == 0xff {
		return nil, errors.New(errPacketMessage(p))
	}
	if p[0] != 10 {
		return nil, fmt.Errorf("不支持的 MySQL 协议版本 %d", p[0])
	}
	h := &mysqlHandshake{}
	i := bytes.IndexByte(p[1:], 0)
	if i < 0 {
		return nil, errors.New("握手包格式错误")
	}
	h.version = string(p[1 : 1+i])
	p = p[2+i:]
	if len(p) < 4+8+1+2 {
		return nil, errors.New("握手包格式错误")
	}
	h.connID = binary.LittleEndian.Uint32(p)
	h.nonce = append([]byte{}, p[4:12]...)
	p = p[13:]
	h.caps = uint32(binary.LittleEndian.Uint16(p))
	p = p[2:]
	if len(p) >= 16 {
		h.charset = p[0]
		h.status = binary.LittleEndian.Uint16(p[1:])
		h.caps |= uint32(binary.LittleEndian.Uint16(p[3:])) << 16
		authLen := int(p[5])
		p = p[16:]
		if h.caps&clientSecureConn != 0 {
			n := max(13, authLen-8)
			if n > len(p) {
				n = len(p)
			}
			part := p[:n]
			if len(part) > 12 {
				part = part[:12]
			}
			h.nonce = append(h.nonce, part...)
			p = p[n:]
		}
		if h.caps&clientPluginAuth != 0 {
			if j := bytes.IndexByte(p, 0); j >= 0 {
				p = p[:j]
			}
			h.plugin = string(p)
		}
	}
	return h, nil
}

// handshakeResponse 客户端的握手响应（HandshakeResponse41）
type handshakeResponse struct {
	caps     uint32
	charset  byte
	user     string
	auth     []byte
	database string
	plugin   string
}

func parseHandshakeResponse(p []byte) (*handshakeResponse, error) {
	if len(p) < 32 {
		return nil, errors.New("握手响应格式错误")
	}
	r := &handshakeResponse{caps: binary.LittleEndian.Uint32(p), charset: p[8]}
	if r.caps&clientProtocol41 == 0 {
		return nil, errors.New("客户端版本过旧（不支持 Protocol 4.1）")
	}
	p = p[32:]
	i := bytes.IndexByte(p, 0)
	if i < 0 {
		return nil, errors.New("握手响应格式错误")
	}
	r.user = string(p[:i])
	p = p[i+1:]
	switch {
	case r.caps&clientPluginAuthLenEnc != 0:
		n, k := lenEncInt(p)
		if k == 0 || uint64(len(p)-k) < n {
			return nil, errors.New("握手响应格式错误")
		}
		r.auth = p[k : k+int(n)]
		p = p[k+int(n):]
	case r.caps&clientSecureConn != 0:
		if len(p) < 1 || len(p)-1 < int(p[0]) {
			return nil, errors.New("握手响应格式错误")
		}
		r.auth = p[1 : 1+int(p[0])]
		p = p[1+int(p[0]):]
	default:
		j := bytes.IndexByte(p, 0)
		if j < 0 {
			j = len(p)
		}
		r.auth = p[:j]
		p = p[min(len(p), j+1):]
	}
	if r.caps&clientConnectWithDB != 0 {
		j := bytes.IndexByte(p, 0)
		if j < 0 {
			j = len(p)
		}
		r.database = string(p[:j])
		p = p[min(len(p), j+1):]
	}
	if r.caps&clientPluginAuth != 0 {
		j := bytes.IndexByte(p, 0)
		if j < 0 {
			j = len(p)
		}
		r.plugin = string(p[:j])
	}
	return r, nil
}

// buildHandshake 代理发给客户端的初始握手包
func buildHandshake(connID uint32, nonce []byte, caps uint32) []byte {
	p := []byte{10}
	p = append(p, "8.0.36-rst-bastion"...)
	p = append(p, 0)
	p = binary.LittleEndian.AppendUint32(p, connID)
	p = append(p, nonce[:8]...)
	p = append(p, 0)
	p = binary.LittleEndian.AppendUint16(p, uint16(caps))
	p = append(p, 45) // utf8mb4_general_ci
	p = binary.LittleEndian.AppendUint16(p, serverStatusAutocommit)
	p = binary.LittleEndian.AppendUint16(p, uint16(caps>>16))
	p = append(p, 21)
	p = append(p, make([]byte, 10)...)
	p = append(p, nonce[8:20]...)
	p = append(p, 0)
	p = append(p, pluginCachingSha2...)
	return append(p, 0)
}

// buildHandshakeResponse 代理以真实账号连接上游时的握手响应
func buildHandshakeResponse(caps uint32, charset byte, user string, auth []byte, database, plugin string) []byte {
	p := binary.LittleEndian.AppendUint32(nil, caps)
	p = binary.LittleEndian.AppendUint32(p, maxCommandBytes)
	p = append(p, charset)
	p = append(p, make([]byte, 23)...)
	p = append(p, user...)
	p = append(p, 0)
	if caps&clientPluginAuthLenEnc != 0 {
		p = appendLenEncInt(p, uint64(len(auth)))
	} else {
		p = append(p, byte(len(auth)))
	}
	p = append(p, auth...)
	if caps&clientConnectWithDB != 0 {
		p = append(p, database...)
		p = append(p, 0)
	}
	if caps&clientPluginAuth != 0 {
		p = append(p, plugin...)
		p = append(p, 0)
	}
	return p
}

// sslRequest 升级 TLS 前发送的短握手响应
func sslRequest(caps uint32, charset byte) []byte {
	p := binary.LittleEndian.AppendUint32(nil, caps)
	p = binary.LittleEndian.AppendUint32(p, maxCommandBytes)
	p = append(p, charset)
	return append(p, make([]byte, 23)...)
}
