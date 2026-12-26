// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"bytes"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// PostgreSQL 前后端协议 3.0 中代理用到的部分

const (
	pgSSLRequest    = 80877103
	pgGSSENCRequest = 80877104
	pgCancelRequest = 80877102
	pgProtocol30    = 196608

	pgScramIterations = 4096
)

// readStartup 读启动阶段的消息（没有类型字节）
func readStartup(r io.Reader) (code uint32, body []byte, err error) {
	var h [8]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[:4])
	if n < 8 || n > 10000 {
		return 0, nil, errors.New("启动消息长度不合法")
	}
	code = binary.BigEndian.Uint32(h[4:])
	body = make([]byte, n-8)
	_, err = io.ReadFull(r, body)
	return code, body, err
}

// readPgHeader 读消息头：类型与消息体长度
func readPgHeader(r io.Reader) (typ byte, n int, err error) {
	var h [5]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return 0, 0, err
	}
	l := binary.BigEndian.Uint32(h[1:])
	if l < 4 {
		return 0, 0, errors.New("消息长度不合法")
	}
	return h[0], int(l - 4), nil
}

func readPgMessage(r io.Reader, limit int) (typ byte, body []byte, err error) {
	typ, n, err := readPgHeader(r)
	if err != nil {
		return 0, nil, err
	}
	if n > limit {
		return 0, nil, fmt.Errorf("消息超过上限 %d MB", limit>>20)
	}
	body = make([]byte, n)
	_, err = io.ReadFull(r, body)
	return typ, body, err
}

func pgMessage(typ byte, body []byte) []byte {
	b := make([]byte, 5, 5+len(body))
	b[0] = typ
	binary.BigEndian.PutUint32(b[1:], uint32(len(body)+4))
	return append(b, body...)
}

func writePgMessage(w io.Writer, typ byte, body []byte) error {
	_, err := w.Write(pgMessage(typ, body))
	return err
}

func pgInt32(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }

// pgError 错误消息体（ErrorResponse）
func pgErrorBody(severity, code, msg string) []byte {
	var b []byte
	b = append(b, 'S')
	b = append(b, severity...)
	b = append(b, 0, 'V')
	b = append(b, severity...)
	b = append(b, 0, 'C')
	b = append(b, code...)
	b = append(b, 0, 'M')
	b = append(b, msg...)
	return append(b, 0, 0)
}

// pgErrorMessage 从 ErrorResponse 取出“严重程度: 消息 (SQLSTATE)”
func pgErrorMessage(body []byte) string {
	var sev, code, msg string
	for len(body) > 1 {
		f := body[0]
		i := bytes.IndexByte(body[1:], 0)
		if i < 0 {
			break
		}
		v := string(body[1 : 1+i])
		switch f {
		case 'S':
			if sev == "" {
				sev = v
			}
		case 'V':
			sev = v
		case 'C':
			code = v
		case 'M':
			msg = v
		}
		body = body[2+i:]
	}
	s := msg
	if sev != "" {
		s = sev + ": " + s
	}
	if code != "" {
		s += " (SQLSTATE " + code + ")"
	}
	return s
}

// parseStartupParams 解析启动参数（key\0value\0 ... \0）
func parseStartupParams(body []byte) map[string]string {
	m := map[string]string{}
	parts := strings.Split(string(body), "\x00")
	for i := 0; i+1 < len(parts); i += 2 {
		if parts[i] == "" {
			break
		}
		m[parts[i]] = parts[i+1]
	}
	return m
}

// cstring 读以 \0 结尾的字符串
func cstring(b []byte) (string, []byte, bool) {
	i := bytes.IndexByte(b, 0)
	if i < 0 {
		return "", nil, false
	}
	return string(b[:i]), b[i+1:], true
}

// commandTagRows CommandComplete 标签里的行数（"SELECT 3"、"INSERT 0 5"、"UPDATE 2"），没有行数时为 -1
func commandTagRows(tag string) int64 {
	tag = strings.TrimRight(tag, "\x00")
	i := strings.LastIndexByte(tag, ' ')
	if i < 0 {
		return -1
	}
	n, err := strconv.ParseInt(tag[i+1:], 10, 64)
	if err != nil {
		return -1
	}
	return n
}

// pgBlockedSQL 被拦截的语句改写成必然报错的语句再交给数据库，客户端照常收到错误响应，协议顺序不受影响。
// 提示用 E'...' 字符串（与 standard_conforming_strings 无关），函数体用随机的 $tag$ 引用，提示里不会出现这个标记。
func pgBlockedSQL(msg string) string {
	msg = strings.ToValidUTF8(strings.ReplaceAll(msg, "\x00", ""), "?")
	lit := "E'" + strings.NewReplacer(`\`, `\\`, "'", `\'`).Replace(msg) + "'"
	var tag string
	for tag == "" || strings.Contains(lit, tag) {
		var b [8]byte
		_, _ = rand.Read(b[:])
		tag = "$rst_" + hex.EncodeToString(b[:]) + "$"
	}
	return "DO " + tag + "BEGIN RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = " + lit + "; END" + tag
}

// scramServer 以服务端身份完成 SCRAM-SHA-256 认证（不支持通道绑定），校验客户端是否知道 password。
// 成功时已发送 AuthenticationSASLFinal，调用方随后发送 AuthenticationOk。
func scramServer(rw io.ReadWriter, password string) (bool, error) {
	if err := writePgMessage(rw, 'R', append(pgInt32(10), "SCRAM-SHA-256\x00\x00"...)); err != nil {
		return false, err
	}
	typ, body, err := readPgMessage(rw, 4096)
	if err != nil {
		return false, err
	}
	if typ != 'p' {
		return false, errors.New("客户端没有使用 SASL 认证")
	}
	mech, rest, ok := cstring(body)
	if !ok || mech != "SCRAM-SHA-256" || len(rest) < 4 {
		return false, errors.New("客户端不支持 SCRAM-SHA-256")
	}
	clientFirst := string(rest[4:])
	var gs2 string
	switch {
	case strings.HasPrefix(clientFirst, "n,"), strings.HasPrefix(clientFirst, "y,"):
		i := strings.Index(clientFirst[2:], ",")
		if i < 0 {
			return false, errors.New("SCRAM 消息格式错误")
		}
		gs2 = clientFirst[:2+i+1]
	default:
		return false, errors.New("代理不支持 SCRAM 通道绑定，请使用 channel_binding=disable 或 prefer")
	}
	bare := clientFirst[len(gs2):]
	cnonce := ""
	for _, attr := range strings.Split(bare, ",") {
		if strings.HasPrefix(attr, "r=") {
			cnonce = attr[2:]
		} else if strings.HasPrefix(attr, "m=") {
			return false, errors.New("不支持的 SCRAM 扩展")
		}
	}
	if cnonce == "" {
		return false, errors.New("SCRAM 消息格式错误")
	}
	sn := make([]byte, 18)
	salt := make([]byte, 16)
	_, _ = rand.Read(sn)
	_, _ = rand.Read(salt)
	nonce := cnonce + base64.StdEncoding.EncodeToString(sn)
	serverFirst := "r=" + nonce + ",s=" + base64.StdEncoding.EncodeToString(salt) + ",i=" + strconv.Itoa(pgScramIterations)
	if err := writePgMessage(rw, 'R', append(pgInt32(11), serverFirst...)); err != nil {
		return false, err
	}
	typ, body, err = readPgMessage(rw, 4096)
	if err != nil {
		return false, err
	}
	if typ != 'p' {
		return false, errors.New("SCRAM 消息格式错误")
	}
	clientFinal := string(body)
	pi := strings.LastIndex(clientFinal, ",p=")
	if pi < 0 {
		return false, nil
	}
	withoutProof := clientFinal[:pi]
	proof, err := base64.StdEncoding.DecodeString(clientFinal[pi+3:])
	if err != nil {
		return false, nil
	}
	var cbind, rnonce string
	for _, attr := range strings.Split(withoutProof, ",") {
		switch {
		case strings.HasPrefix(attr, "c="):
			cbind = attr[2:]
		case strings.HasPrefix(attr, "r="):
			rnonce = attr[2:]
		}
	}
	if cbind != base64.StdEncoding.EncodeToString([]byte(gs2)) || subtle.ConstantTimeCompare([]byte(rnonce), []byte(nonce)) != 1 {
		return false, nil
	}
	salted, err := pbkdf2.Key(sha256.New, password, salt, pgScramIterations, 32)
	if err != nil {
		return false, err
	}
	clientKey := hmacSum(salted, "Client Key")
	storedKey := sha256.Sum256(clientKey)
	authMessage := bare + "," + serverFirst + "," + withoutProof
	sig := hmacSum(storedKey[:], authMessage)
	want := make([]byte, len(clientKey))
	for i := range want {
		want[i] = clientKey[i] ^ sig[i]
	}
	if subtle.ConstantTimeCompare(want, proof) != 1 {
		return false, nil
	}
	serverSig := hmacSum(hmacSum(salted, "Server Key"), authMessage)
	if err := writePgMessage(rw, 'R', append(pgInt32(12), ("v="+base64.StdEncoding.EncodeToString(serverSig))...)); err != nil {
		return false, err
	}
	return true, nil
}

func hmacSum(key []byte, msg string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(msg))
	return h.Sum(nil)
}
