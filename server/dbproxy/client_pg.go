// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// pgClient 网页客户端的 PostgreSQL 连接。每条语句用扩展查询协议的未命名语句执行（不缓存预备语句，BEGIN、SET 等会话状态保持）：
// 服务器拒绝在一个 Parse 里放多条语句，因此执行的正是经过检查的那一条；
// 超时取消后 pgx 会关闭连接，下一条语句前自动重连。
type pgClient struct {
	target   *Target
	database string
	conn     *pgx.Conn
}

func pgConfig(t *Target, database string) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		return nil, err
	}
	cfg.Host = t.Host
	cfg.Port = uint16(t.Port)
	cfg.User = t.Username
	cfg.Password = t.Password
	cfg.Database = database
	if cfg.Database == "" {
		cfg.Database = "postgres"
	}
	cfg.TLSConfig = t.TLSConfig()
	cfg.Fallbacks = nil
	cfg.AfterNetConnect = t.pgAuthPolicy().afterNetConnect
	cfg.ConnectTimeout = 10 * time.Second
	cfg.RuntimeParams = map[string]string{"application_name": "rst-bastion"}
	cfg.DefaultQueryExecMode = pgx.QueryExecModeExec
	cfg.StatementCacheCapacity = 0
	cfg.DescriptionCacheCapacity = 0
	return cfg, nil
}

func openPostgres(ctx context.Context, t *Target, database string) (*pgClient, error) {
	c := &pgClient{target: t, database: database}
	if err := c.connect(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *pgClient) connect(ctx context.Context) error {
	cfg, err := pgConfig(c.target, c.database)
	if err != nil {
		return err
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return err
	}
	c.conn = conn
	c.database = cfg.Database
	return nil
}

func (c *pgClient) ready(ctx context.Context) error {
	if c.conn == nil || c.conn.IsClosed() {
		return c.connect(ctx)
	}
	return nil
}

func (c *pgClient) ServerVersion() string {
	if c.conn == nil {
		return ""
	}
	return c.conn.PgConn().ParameterStatus("server_version")
}

func (c *pgClient) Database() string { return c.database }

func (c *pgClient) Close() error {
	if c.conn == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return c.conn.Close(ctx)
}

func (c *pgClient) Exec(ctx context.Context, stmt string, lim Limits) (*Result, error) {
	r := &Result{Statement: stmt, Affected: -1}
	if err := c.ready(ctx); err != nil {
		return nil, err
	}
	rows, err := c.conn.Query(ctx, stmt)
	if err != nil {
		r.Kind, r.Error = "error", pgError(ctx, err)
		return r, nil
	}
	fields := rows.FieldDescriptions()
	tm := c.conn.TypeMap()
	for _, f := range fields {
		typ := ""
		if t, ok := tm.TypeForOID(f.DataTypeOID); ok {
			typ = t.Name
		}
		r.Columns = append(r.Columns, Column{Name: f.Name, Type: typ})
	}
	r.Rows = [][]any{}
	budget := rowBudget{lim: lim}
	for rows.Next() {
		raw := rows.RawValues()
		if !budget.fits(len(r.Rows), raw) {
			r.Truncated = true
			break
		}
		row := make([]any, len(raw))
		for i, b := range raw {
			row[i] = cellValue(b, b == nil)
		}
		r.Rows = append(r.Rows, row)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		r.Kind, r.Error, r.Rows, r.Columns = "error", pgError(ctx, err), nil, nil
		return r, nil
	}
	if len(fields) == 0 {
		r.Kind, r.Rows = "exec", nil
		r.Affected = rows.CommandTag().RowsAffected()
		return r, nil
	}
	r.Kind = "rows"
	return r, nil
}

// pgError 带上 SQLSTATE 的错误说明
func pgError(ctx context.Context, err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Severity + ": " + pgErr.Message + " (SQLSTATE " + pgErr.Code + ")"
	}
	return timeoutMessage(ctx, err)
}

// Use PostgreSQL 的库不能在连接内切换，用新库重新连接（失败时保留原连接）
func (c *pgClient) Use(ctx context.Context, database string) error {
	old, oldDB := c.conn, c.database
	c.database = database
	if err := c.connect(ctx); err != nil {
		c.conn, c.database = old, oldDB
		return err
	}
	if old != nil {
		cctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = old.Close(cctx)
		cancel()
	}
	return nil
}

func (c *pgClient) Browse(ctx context.Context, req BrowseRequest) ([]Entry, error) {
	if err := c.ready(ctx); err != nil {
		return nil, err
	}
	var (
		query string
		args  []any
	)
	switch req.Level {
	case "databases":
		query = "SELECT datname, 'database' FROM pg_database WHERE NOT datistemplate AND datallowconn ORDER BY datname"
	case "namespaces":
		query = `SELECT nspname, 'schema' FROM pg_namespace
			WHERE nspname NOT IN ('pg_catalog', 'information_schema') AND nspname NOT LIKE 'pg\_toast%' AND nspname NOT LIKE 'pg\_temp\_%'
			ORDER BY nspname`
	case "tables":
		query = `SELECT c.relname, CASE c.relkind WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized view' WHEN 'f' THEN 'foreign table' WHEN 'p' THEN 'partitioned table' ELSE 'table' END
			FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = $1 AND c.relkind IN ('r', 'v', 'm', 'f', 'p') ORDER BY c.relname LIMIT 2000`
		args = []any{req.Namespace}
	case "columns":
		query = `SELECT a.attname, format_type(a.atttypid, a.atttypmod)
			FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = $1 AND c.relname = $2 AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum`
		args = []any{req.Namespace, req.Table}
	default:
		return nil, errors.New("不支持的浏览层级")
	}
	// 结构查询用扩展协议传参，不经过简单查询拼接
	rows, err := c.conn.Query(ctx, query, append([]any{pgx.QueryExecModeExec}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Entry{}
	for rows.Next() {
		var name, typ string
		if err := rows.Scan(&name, &typ); err != nil {
			return nil, err
		}
		out = append(out, Entry{Name: name, Type: typ})
	}
	return out, rows.Err()
}
