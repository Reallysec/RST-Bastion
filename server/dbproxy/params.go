// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// 预备语句每次执行绑定的参数，转成审批人与审计能读的文本：「参数：?1 = 'abc', ?2 = 42」。
// 文本按 SQL 字符串常量的样子加引号；不是有效 UTF-8、含控制字符或不可见字符的内容显示为十六进制 x'..'。
// 单个值最多显示 paramMaxBytes 字节，超出时注明总长度。

const paramMaxBytes = 200

var (
	errParamFormat   = errors.New("预备语句的参数格式无法解析，已拦截")
	errParamLongData = errors.New("参数以长数据方式（COM_STMT_SEND_LONG_DATA）发送，审批人无法查看，已拦截")
)

// paramText 一个值的显示形式
func paramText(b []byte) string {
	cut := b
	if len(cut) > paramMaxBytes {
		cut = cut[:paramMaxBytes]
		for len(cut) > 0 && !utf8.Valid(cut) && len(b)-len(cut) < 4 {
			cut = cut[:len(cut)-1]
		}
	}
	s := ""
	if printable(cut) {
		s = "'" + strings.ReplaceAll(string(cut), "'", "''") + "'"
	} else {
		s = "x'" + hex.EncodeToString(cut) + "'"
	}
	if len(cut) < len(b) {
		s += fmt.Sprintf("…（共 %d 字节）", len(b))
	}
	return s
}

func printable(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for _, r := range string(b) {
		if r != '\t' && r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || invisibleRune(r) && r != ' ') {
			return false
		}
	}
	return true
}

func paramsLine(prefix string, values []string) string {
	if len(values) == 0 {
		return ""
	}
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = fmt.Sprintf("%s%d = %s", prefix, i+1, v)
	}
	return "参数：" + strings.Join(parts, ", ")
}

// ---------------------------------------------------------------- MySQL

// mysqlExecuteParams 解析 COM_STMT_EXECUTE 的参数。n 为语句的参数个数；types 为上次绑定的类型
// （本次 new_params_bound_flag 为 0 时沿用），返回这次使用的类型。long 为已用长数据发送的参数
func mysqlExecuteParams(cmd []byte, n int, types []byte, long map[uint16]bool) (string, []byte, error) {
	if n == 0 {
		return "", types, nil
	}
	p := 10 // 命令、语句 ID、flags、iteration count
	nullLen := (n + 7) / 8
	if len(cmd) < p+nullLen+1 {
		return "", types, errParamFormat
	}
	nulls := cmd[p : p+nullLen]
	p += nullLen
	if cmd[p] == 1 {
		p++
		if len(cmd) < p+2*n {
			return "", types, errParamFormat
		}
		types = append([]byte(nil), cmd[p:p+2*n]...)
		p += 2 * n
	} else {
		p++
	}
	if len(types) != 2*n {
		return "", types, errParamFormat
	}
	values := make([]string, n)
	for i := 0; i < n; i++ {
		if nulls[i/8]&(1<<(i%8)) != 0 {
			values[i] = "NULL"
			continue
		}
		if long[uint16(i)] {
			return "", types, errParamLongData
		}
		v, size, err := mysqlBinaryValue(cmd[p:], types[2*i], types[2*i+1]&0x80 != 0)
		if err != nil {
			return "", types, err
		}
		values[i] = v
		p += size
	}
	return paramsLine("?", values), types, nil
}

// mysqlBinaryValue 二进制协议里一个值的文本形式与占用的字节数
func mysqlBinaryValue(b []byte, typ byte, unsigned bool) (string, int, error) {
	need := func(n int) error {
		if len(b) < n {
			return errParamFormat
		}
		return nil
	}
	switch typ {
	case 0x06: // NULL
		return "NULL", 0, nil
	case 0x01: // TINY
		if err := need(1); err != nil {
			return "", 0, err
		}
		if unsigned {
			return strconv.FormatUint(uint64(b[0]), 10), 1, nil
		}
		return strconv.FormatInt(int64(int8(b[0])), 10), 1, nil
	case 0x02, 0x0d: // SHORT、YEAR
		if err := need(2); err != nil {
			return "", 0, err
		}
		v := binary.LittleEndian.Uint16(b)
		if unsigned || typ == 0x0d {
			return strconv.FormatUint(uint64(v), 10), 2, nil
		}
		return strconv.FormatInt(int64(int16(v)), 10), 2, nil
	case 0x03, 0x09: // LONG、INT24
		if err := need(4); err != nil {
			return "", 0, err
		}
		v := binary.LittleEndian.Uint32(b)
		if unsigned {
			return strconv.FormatUint(uint64(v), 10), 4, nil
		}
		return strconv.FormatInt(int64(int32(v)), 10), 4, nil
	case 0x08: // LONGLONG
		if err := need(8); err != nil {
			return "", 0, err
		}
		v := binary.LittleEndian.Uint64(b)
		if unsigned {
			return strconv.FormatUint(v, 10), 8, nil
		}
		return strconv.FormatInt(int64(v), 10), 8, nil
	case 0x04: // FLOAT
		if err := need(4); err != nil {
			return "", 0, err
		}
		return strconv.FormatFloat(float64(math.Float32frombits(binary.LittleEndian.Uint32(b))), 'g', -1, 32), 4, nil
	case 0x05: // DOUBLE
		if err := need(8); err != nil {
			return "", 0, err
		}
		return strconv.FormatFloat(math.Float64frombits(binary.LittleEndian.Uint64(b)), 'g', -1, 64), 8, nil
	case 0x0a, 0x07, 0x0c: // DATE、TIMESTAMP、DATETIME
		if err := need(1); err != nil {
			return "", 0, err
		}
		n := int(b[0])
		if err := need(1 + n); err != nil {
			return "", 0, err
		}
		d := b[1 : 1+n]
		switch n {
		case 0:
			return "'0000-00-00 00:00:00'", 1, nil
		case 4:
			return fmt.Sprintf("'%04d-%02d-%02d'", binary.LittleEndian.Uint16(d), d[2], d[3]), 1 + n, nil
		case 7:
			return fmt.Sprintf("'%04d-%02d-%02d %02d:%02d:%02d'", binary.LittleEndian.Uint16(d), d[2], d[3], d[4], d[5], d[6]), 1 + n, nil
		case 11:
			return fmt.Sprintf("'%04d-%02d-%02d %02d:%02d:%02d.%06d'", binary.LittleEndian.Uint16(d), d[2], d[3], d[4], d[5], d[6], binary.LittleEndian.Uint32(d[7:])), 1 + n, nil
		}
		return "", 0, errParamFormat
	case 0x0b: // TIME
		if err := need(1); err != nil {
			return "", 0, err
		}
		n := int(b[0])
		if err := need(1 + n); err != nil {
			return "", 0, err
		}
		d := b[1 : 1+n]
		switch n {
		case 0:
			return "'00:00:00'", 1, nil
		case 8, 12:
			sign := ""
			if d[0] == 1 {
				sign = "-"
			}
			hours := int(binary.LittleEndian.Uint32(d[1:]))*24 + int(d[5])
			s := fmt.Sprintf("'%s%02d:%02d:%02d", sign, hours, d[6], d[7])
			if n == 12 {
				s += fmt.Sprintf(".%06d", binary.LittleEndian.Uint32(d[8:]))
			}
			return s + "'", 1 + n, nil
		}
		return "", 0, errParamFormat
	case 0x00, 0x0f, 0x10, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff:
		// DECIMAL、VARCHAR、BIT、JSON、NEWDECIMAL、ENUM、SET、各种 BLOB、VAR_STRING、STRING、GEOMETRY：长度编码的字节串
		n, size, ok := lenencInt(b)
		if !ok || uint64(len(b)-size) < n {
			return "", 0, errParamFormat
		}
		v := b[size : size+int(n)]
		if typ == 0x00 || typ == 0xf6 {
			return string(v), size + int(n), nil // 十进制数字
		}
		return paramText(v), size + int(n), nil
	}
	return "", 0, errParamFormat
}

func lenencInt(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	switch b[0] {
	case 0xfc:
		if len(b) < 3 {
			return 0, 0, false
		}
		return uint64(binary.LittleEndian.Uint16(b[1:])), 3, true
	case 0xfd:
		if len(b) < 4 {
			return 0, 0, false
		}
		return uint64(b[1]) | uint64(b[2])<<8 | uint64(b[3])<<16, 4, true
	case 0xfe:
		if len(b) < 9 {
			return 0, 0, false
		}
		return binary.LittleEndian.Uint64(b[1:]), 9, true
	case 0xfb, 0xff:
		return 0, 0, false
	}
	return uint64(b[0]), 1, true
}

// ---------------------------------------------------------------- PostgreSQL

// pgParseTypes Parse 消息里声明的参数类型 OID（rest 为语句文本之后的部分）
func pgParseTypes(rest []byte) []uint32 {
	if len(rest) < 2 {
		return nil
	}
	n := int(binary.BigEndian.Uint16(rest))
	if len(rest) < 2+4*n {
		return nil
	}
	out := make([]uint32, n)
	for i := range out {
		out[i] = binary.BigEndian.Uint32(rest[2+4*i:])
	}
	return out
}

// pgBindParams 解析 Bind 消息里参数格式与值之后的部分（rest 从参数格式个数开始），返回参数的文本形式
func pgBindParams(rest []byte, oids []uint32) (string, error) {
	rd := func(n int) ([]byte, error) {
		if len(rest) < n {
			return nil, errParamFormat
		}
		b := rest[:n]
		rest = rest[n:]
		return b, nil
	}
	b, err := rd(2)
	if err != nil {
		return "", err
	}
	nf := int(binary.BigEndian.Uint16(b))
	formats := make([]uint16, nf)
	for i := range formats {
		if b, err = rd(2); err != nil {
			return "", err
		}
		formats[i] = binary.BigEndian.Uint16(b)
	}
	if b, err = rd(2); err != nil {
		return "", err
	}
	np := int(binary.BigEndian.Uint16(b))
	values := make([]string, np)
	for i := 0; i < np; i++ {
		if b, err = rd(4); err != nil {
			return "", err
		}
		n := int32(binary.BigEndian.Uint32(b))
		if n < 0 {
			values[i] = "NULL"
			continue
		}
		v, err := rd(int(n))
		if err != nil {
			return "", err
		}
		format := uint16(0)
		switch {
		case nf == 1:
			format = formats[0]
		case nf > i:
			format = formats[i]
		}
		var oid uint32
		if i < len(oids) {
			oid = oids[i]
		}
		values[i] = pgValue(v, format, oid)
	}
	return paramsLine("$", values), nil
}

// pgValue 一个参数值：文本格式按字符串显示；二进制格式解码常见的类型，其余显示十六进制
func pgValue(v []byte, format uint16, oid uint32) string {
	if format == 0 {
		return paramText(v)
	}
	switch {
	case oid == 16 && len(v) == 1: // bool
		return strconv.FormatBool(v[0] != 0)
	case oid == 21 && len(v) == 2: // int2
		return strconv.Itoa(int(int16(binary.BigEndian.Uint16(v))))
	case oid == 23 && len(v) == 4: // int4
		return strconv.Itoa(int(int32(binary.BigEndian.Uint32(v))))
	case oid == 20 && len(v) == 8: // int8
		return strconv.FormatInt(int64(binary.BigEndian.Uint64(v)), 10)
	case oid == 700 && len(v) == 4: // float4
		return strconv.FormatFloat(float64(math.Float32frombits(binary.BigEndian.Uint32(v))), 'g', -1, 32)
	case oid == 701 && len(v) == 8: // float8
		return strconv.FormatFloat(math.Float64frombits(binary.BigEndian.Uint64(v)), 'g', -1, 64)
	case oid == 25 || oid == 1043 || oid == 1042 || oid == 19: // text、varchar、bpchar、name：二进制格式就是 UTF-8 文本
		return paramText(v)
	}
	if len(v) > paramMaxBytes {
		return "x'" + hex.EncodeToString(v[:paramMaxBytes]) + fmt.Sprintf("'…（共 %d 字节）", len(v))
	}
	return "x'" + hex.EncodeToString(v) + "'"
}
