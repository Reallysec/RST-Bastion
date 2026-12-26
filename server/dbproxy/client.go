// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"unicode/utf8"

	"next-terminal/server/common/nt"
)

const (
	// DefaultMaxRows 网页客户端每个结果集默认返回的行数；MaxRowsLimit 是可选的上限
	DefaultMaxRows = 500
	MaxRowsLimit   = 5000
	// DefaultTimeoutSec 语句默认超时（秒）；MaxTimeoutSec 是可选的上限
	DefaultTimeoutSec = 30
	MaxTimeoutSec     = 300
	// maxCellBytes 单元格内容保留的字节数，超出部分截断
	maxCellBytes = 32 << 10
	// maxBinaryBytes 二进制内容按十六进制显示时保留的字节数
	maxBinaryBytes = 2048
)

// Column 结果集的列
type Column struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// Result 一条语句的执行结果
type Result struct {
	Statement string `json:"statement"`
	// rows：结果集；exec：无结果集（返回影响行数）；reply：Redis 回复；error：执行出错；blocked：被拦截
	Kind      string   `json:"kind"`
	Columns   []Column `json:"columns,omitempty"`
	Rows      [][]any  `json:"rows,omitempty"`
	Truncated bool     `json:"truncated,omitempty"`
	// 影响的行数，-1 为不适用
	Affected   int64  `json:"affected"`
	Reply      string `json:"reply,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMs int64  `json:"durationMs"`
}

// rowCount 审计记录里的行数：结果集为返回的行数，其余为影响的行数
func (r *Result) rowCount() int64 {
	if r.Kind == "rows" {
		return int64(len(r.Rows))
	}
	return r.Affected
}

// Entry 结构浏览中的一项（库、模式、表、列、键）
type Entry struct {
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
}

// BrowseRequest 结构浏览：level 为 databases（库）、namespaces（MySQL 的库 / PostgreSQL 的模式）、
// tables、columns，Redis 为 keys（Pattern 匹配）
type BrowseRequest struct {
	Level     string `json:"level"`
	Namespace string `json:"namespace"`
	Table     string `json:"table"`
	Pattern   string `json:"pattern"`
}

// Client 网页客户端使用的上游连接（同一会话内语句串行执行，保持会话状态：当前库、事务、SET 等）
type Client interface {
	// Exec 执行一条语句；数据库返回的错误放在 Result.Error 里，error 只表示连接已不可用。
	// 读取结果时按 lim 计数，达到行数或字节数上限即停止读取（Truncated）
	Exec(ctx context.Context, stmt string, lim Limits) (*Result, error)
	Browse(ctx context.Context, req BrowseRequest) ([]Entry, error)
	// Use 切换当前库（MySQL USE、PostgreSQL 重新连接、Redis SELECT）
	Use(ctx context.Context, database string) error
	ServerVersion() string
	// Database 当前库（审计记录用）
	Database() string
	Close() error
}

// openClient 按协议连接上游
func openClient(ctx context.Context, t *Target) (Client, error) {
	switch t.Protocol {
	case nt.MySQL:
		return openMySQL(ctx, t, t.Database)
	case nt.PostgreSQL:
		return openPostgres(ctx, t, t.Database)
	case nt.Redis:
		return openRedis(ctx, t)
	}
	return nil, fmt.Errorf("不支持的数据库协议：%s", t.Protocol)
}

// cellValue 把原始字节转成显示用的值：NULL 为 nil，非 UTF-8 内容按十六进制显示，过长时截断
func cellValue(b []byte, isNull bool) any {
	if isNull {
		return nil
	}
	if !utf8.Valid(b) {
		if len(b) > maxBinaryBytes {
			return "0x" + hex.EncodeToString(b[:maxBinaryBytes]) + "…"
		}
		return "0x" + hex.EncodeToString(b)
	}
	s, cut := truncateBytes(string(b[:min(len(b), maxCellBytes+4)]), maxCellBytes)
	if cut {
		s += "…"
	}
	return s
}

var errTimeout = errors.New("语句执行超时，已取消")

// timeoutMessage 超时的提示
func timeoutMessage(ctx context.Context, err error) string {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errTimeout.Error()
	}
	return err.Error()
}

// Limits 一个结果集最多读取的行数与大致字节数
type Limits struct {
	MaxRows  int
	MaxBytes int
}

// rowBudget 读取结果集时累计行与字节数
type rowBudget struct {
	lim   Limits
	bytes int
}

// fits 计入一行原始数据（转换成显示值之前判断，不为超出预算的行分配内存），返回是否保留这一行；
// 不保留时调用方停止读取并标记截断
func (b *rowBudget) fits(rows int, raw [][]byte) bool {
	if rows >= b.lim.MaxRows {
		return false
	}
	b.bytes += rawRowSize(raw)
	return b.bytes <= b.lim.MaxBytes
}

// rawRowSize 原始行的字节数（转换显示值之前先判断，避免为超出预算的行分配内存）
func rawRowSize(raw [][]byte) int {
	n := 16
	for _, b := range raw {
		n += min(len(b), maxCellBytes) + 8
	}
	return n
}
