// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"next-terminal/server/utils"

	"github.com/go-sql-driver/mysql"
)

type nopLogger struct{}

func (nopLogger) Print(...any) {}

func init() {
	// 驱动默认把连接错误打印到标准错误，统一由调用方记录
	_ = mysql.SetLogger(nopLogger{})
}

// mysqlClient 网页客户端的 MySQL 连接。连接池只保留一条连接，USE、事务、SET 等会话状态在语句之间保持；
// 超时取消时驱动会断开这条连接，下一条语句自动重连（会话状态随之丢失，回到资产的默认库）。
//
// 驱动不直接连接数据库，而是经内存管道连到代理（见 serveMySQLBridge）：上游认证由代理按原生代理的同一套规则完成
// （明文密码只发给校验证书的 TLS 连接、不索取服务器公钥、不开启多语句），驱动拿不到数据库密码。
type mysqlClient struct {
	db      *sql.DB
	cfg     *mysql.Config
	version string
	bridge  string
}

// mysqlBridges 驱动拨号地址 → 上游
var mysqlBridges sync.Map

const mysqlBridgeNet = "rst-bridge"

func init() {
	mysql.RegisterDialContext(mysqlBridgeNet, func(ctx context.Context, addr string) (net.Conn, error) {
		v, ok := mysqlBridges.Load(addr)
		if !ok {
			return nil, errors.New("连接已关闭")
		}
		a, b := net.Pipe()
		go serveMySQLBridge(b, v.(*Target))
		return a, nil
	})
}

func mysqlConfig(bridge string, t *Target, database string) *mysql.Config {
	cfg := mysql.NewConfig()
	cfg.Net = mysqlBridgeNet
	cfg.Addr = bridge
	cfg.User = t.Username
	cfg.DBName = database
	cfg.AllowNativePasswords = true
	cfg.Timeout = 30 * time.Second
	cfg.Logger = nopLogger{}
	return cfg
}

func openMySQL(ctx context.Context, t *Target, database string) (*mysqlClient, error) {
	bridge := utils.UUID()
	mysqlBridges.Store(bridge, t)
	c := &mysqlClient{cfg: mysqlConfig(bridge, t, database), bridge: bridge}
	if err := c.connect(ctx); err != nil {
		mysqlBridges.Delete(bridge)
		return nil, err
	}
	return c, nil
}

// serveMySQLBridge 管道另一端：接受驱动的握手（不校验驱动的密码，管道只在进程内），
// 以驱动请求的能力、字符集与库登录上游，然后双向转发
func serveMySQLBridge(conn net.Conn, t *Target) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := writeFrame(conn, 0, buildHandshake(1, newScramble(), proxyCaps)); err != nil {
		return
	}
	seq, p, err := readPacket(conn, mysqlHandshakeLimit)
	if err != nil {
		return
	}
	resp, err := parseHandshakeResponse(p)
	if err != nil {
		_, _ = writePacket(conn, seq+1, errPacket(1043, "08S01", err.Error()))
		return
	}
	up, _, err := dialMySQL(t, resp.database, resp.caps, resp.charset)
	if err != nil {
		_, _ = writePacket(conn, seq+1, errPacket(1045, "28000", err.Error()))
		return
	}
	defer up.Close()
	if _, err := writePacket(conn, seq+1, okPayload(serverStatusAutocommit)); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, conn)
		_ = up.Close()
		close(done)
	}()
	_, _ = io.Copy(conn, up)
	_ = conn.Close()
	<-done
}

func (c *mysqlClient) connect(ctx context.Context) error {
	connector, err := mysql.NewConnector(c.cfg)
	if err != nil {
		return err
	}
	db := sql.OpenDB(connector)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
	if err := db.QueryRowContext(ctx, "SELECT VERSION()").Scan(&c.version); err != nil {
		_ = db.Close()
		return err
	}
	c.db = db
	return nil
}

func (c *mysqlClient) ServerVersion() string { return c.version }

func (c *mysqlClient) Close() error {
	mysqlBridges.Delete(c.bridge)
	return c.db.Close()
}

func (c *mysqlClient) Exec(ctx context.Context, stmt string, lim Limits) (*Result, error) {
	r := &Result{Statement: stmt, Affected: -1}
	if !returnsRows(stmt) {
		res, err := c.db.ExecContext(ctx, stmt)
		if err != nil {
			r.Kind, r.Error = "error", timeoutMessage(ctx, err)
			return r, nil
		}
		r.Kind = "exec"
		r.Affected, _ = res.RowsAffected()
		if w := leadingWords(Normalize("mysql", stmt), 1); len(w) == 1 && w[0] == "USE" {
			var db sql.NullString
			if c.db.QueryRowContext(ctx, "SELECT DATABASE()").Scan(&db) == nil {
				c.cfg.DBName = db.String
			}
		}
		return r, nil
	}
	rows, err := c.db.QueryContext(ctx, stmt)
	if err != nil {
		r.Kind, r.Error = "error", timeoutMessage(ctx, err)
		return r, nil
	}
	defer rows.Close()
	types, _ := rows.ColumnTypes()
	for _, ct := range types {
		r.Columns = append(r.Columns, Column{Name: ct.Name(), Type: strings.ToLower(ct.DatabaseTypeName())})
	}
	raw := make([]sql.RawBytes, len(types))
	dest := make([]any, len(types))
	for i := range raw {
		dest[i] = &raw[i]
	}
	r.Rows = [][]any{}
	budget := rowBudget{lim: lim}
	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			r.Kind, r.Error = "error", err.Error()
			return r, nil
		}
		if !budget.fits(len(r.Rows), rawSlices(raw)) {
			r.Truncated = true
			break
		}
		row := make([]any, len(raw))
		for i, b := range raw {
			row[i] = cellValue(b, b == nil)
		}
		r.Rows = append(r.Rows, row)
	}
	if err := rows.Err(); err != nil {
		r.Kind, r.Error = "error", timeoutMessage(ctx, err)
		return r, nil
	}
	r.Kind = "rows"
	return r, nil
}

func (c *mysqlClient) Use(ctx context.Context, database string) error {
	if _, err := c.db.ExecContext(ctx, "USE "+quoteMySQLIdent(database)); err != nil {
		return err
	}
	c.cfg.DBName = database
	return nil
}

func quoteMySQLIdent(s string) string {
	return "`" + strings.ReplaceAll(s, "`", "``") + "`"
}

func (c *mysqlClient) Browse(ctx context.Context, req BrowseRequest) ([]Entry, error) {
	var (
		query string
		args  []any
	)
	switch req.Level {
	case "databases", "namespaces":
		query = "SELECT SCHEMA_NAME, 'database' FROM information_schema.SCHEMATA ORDER BY SCHEMA_NAME"
	case "tables":
		query = "SELECT TABLE_NAME, LOWER(TABLE_TYPE) FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME LIMIT 2000"
		args = []any{req.Namespace}
	case "columns":
		query = "SELECT COLUMN_NAME, COLUMN_TYPE FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION"
		args = []any{req.Namespace, req.Table}
	default:
		return nil, errors.New("不支持的浏览层级")
	}
	return queryEntries(ctx, c.db, query, args...)
}

func queryEntries(ctx context.Context, db *sql.DB, query string, args ...any) ([]Entry, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Entry{}
	for rows.Next() {
		var name, typ sql.NullString
		if err := rows.Scan(&name, &typ); err != nil {
			return nil, err
		}
		out = append(out, Entry{Name: name.String, Type: typ.String})
	}
	return out, rows.Err()
}

// Database 当前库（记录最近一次 USE）
func (c *mysqlClient) Database() string { return c.cfg.DBName }

func rawSlices(raw []sql.RawBytes) [][]byte {
	out := make([][]byte, len(raw))
	for i, b := range raw {
		out[i] = b
	}
	return out
}
