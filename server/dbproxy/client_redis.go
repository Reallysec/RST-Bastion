// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// redisClient 网页客户端的 Redis 连接：固定使用一条连接（SELECT、MULTI 等状态在命令之间保持）
type redisClient struct {
	client  *redis.Client
	conn    *redis.Conn
	db      int
	version string
	// inMulti 连接处于 MULTI 中；dirty 事务里有命令被拦截（没有进入队列），EXEC 时整个事务放弃，见 relayRedis
	inMulti, dirty bool
}

// Denied 记下一条被拦截、没有发给 Redis 的命令（事务中时整个事务作废）
func (c *redisClient) Denied() {
	if c.inMulti {
		c.dirty = true
	}
}

// redisDeniedWeb 网页命令台不支持的命令：订阅、监控、复制会持续推送数据；AUTH、HELLO、RESET 会改变登录身份
var redisDeniedWeb = map[string]string{
	"SUBSCRIBE": "", "PSUBSCRIBE": "", "SSUBSCRIBE": "", "UNSUBSCRIBE": "", "PUNSUBSCRIBE": "", "SUNSUBSCRIBE": "",
	"MONITOR": "", "SYNC": "", "PSYNC": "", "REPLCONF": "",
	"AUTH": "", "HELLO": "", "RESET": "", "QUIT": "",
}

// redisDeniedSubcommands 会让连接不再按“一条命令一个回复”工作的子命令
func redisDeniedArgs(args []string) bool {
	if len(args) >= 2 && strings.EqualFold(args[0], "CLIENT") {
		sub := strings.ToUpper(args[1])
		if sub == "REPLY" || sub == "TRACKING" {
			return true
		}
	}
	return false
}

func openRedis(ctx context.Context, t *Target) (*redisClient, error) {
	db := 0
	if t.Database != "" {
		n, err := strconv.Atoi(t.Database)
		if err != nil || n < 0 {
			return nil, errors.New("Redis 的默认数据库必须是库编号（0、1、2…）")
		}
		db = n
	}
	c := &redisClient{db: db}
	c.client = redis.NewClient(&redis.Options{
		Addr:                  t.Addr(),
		Username:              t.Username,
		Password:              t.Password,
		DB:                    db,
		TLSConfig:             t.TLSConfig(),
		Protocol:              2,
		DialTimeout:           10 * time.Second,
		ContextTimeoutEnabled: true,
		PoolSize:              1,
		MaxRetries:            -1,
		DisableIdentity:       true,
	})
	c.conn = c.client.Conn()
	info, err := c.conn.Info(ctx, "server").Result()
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	for _, line := range strings.Split(info, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "redis_version:"); ok {
			c.version = v
		}
	}
	return c, nil
}

func (c *redisClient) ServerVersion() string { return c.version }

func (c *redisClient) Database() string { return strconv.Itoa(c.db) }

func (c *redisClient) Close() error {
	if c.conn != nil {
		_ = c.conn.Close()
	}
	return c.client.Close()
}

// Exec 执行一行命令（支持单双引号与反斜杠转义）
func (c *redisClient) Exec(ctx context.Context, line string, lim Limits) (*Result, error) {
	args, err := SplitRedisArgs(line)
	if err != nil {
		return &Result{Statement: line, Kind: "error", Error: err.Error(), Affected: -1}, nil
	}
	return c.ExecArgs(ctx, line, args, lim)
}

// ExecArgs 执行已拆分的命令（网页客户端先拆分、按拆分结果检查，再执行同一组参数）
func (c *redisClient) ExecArgs(ctx context.Context, line string, args []string, lim Limits) (*Result, error) {
	r := &Result{Statement: line, Kind: "reply", Affected: -1}
	if len(args) == 0 {
		r.Kind, r.Error = "error", "请输入命令"
		return r, nil
	}
	name := strings.ToUpper(args[0])
	if name == "EXEC" && c.dirty {
		c.inMulti, c.dirty = false, false
		if err := c.conn.Do(ctx, "DISCARD").Err(); err != nil && ctx.Err() != nil {
			c.reconnect()
		}
		r.Kind, r.Error = "error", "(error) EXECABORT "+errRedisExecAbort
		return r, nil
	}
	if _, denied := redisDeniedWeb[name]; denied || redisDeniedArgs(args) {
		c.Denied()
		r.Kind, r.Error = "error", fmt.Sprintf("网页命令台不支持 %s 命令", name)
		return r, nil
	}
	callArgs := make([]any, len(args))
	for i, a := range args {
		callArgs[i] = a
	}
	v, err := c.conn.Do(ctx, callArgs...).Result()
	switch name {
	case "MULTI":
		if err == nil {
			c.inMulti, c.dirty = true, false
		}
	case "EXEC", "DISCARD":
		c.inMulti, c.dirty = false, false
	}
	switch {
	case errors.Is(err, redis.Nil):
		r.Reply = "(nil)"
	case err != nil:
		var rerr redis.Error
		if errors.As(err, &rerr) {
			r.Kind, r.Error = "error", "(error) "+rerr.Error()
			return r, nil
		}
		if ctx.Err() != nil {
			r.Kind, r.Error = "error", timeoutMessage(ctx, err)
			c.reconnect()
			return r, nil
		}
		return nil, err
	default:
		r.Reply = formatRedisReply(v, "")
		if s, cut := truncateBytes(r.Reply, lim.MaxBytes); cut {
			r.Reply, r.Truncated = s+" …", true
		}
		if arr, ok := v.([]any); ok {
			r.Affected = int64(len(arr))
		}
	}
	if name == "SELECT" && err == nil && len(args) == 2 {
		if n, e := strconv.Atoi(args[1]); e == nil {
			c.db = n
		}
	}
	return r, nil
}

// reconnect 超时后连接里可能残留未读的回复，换一条新连接并回到当前库
func (c *redisClient) reconnect() {
	_ = c.conn.Close()
	c.inMulti, c.dirty = false, false
	c.conn = c.client.Conn()
	if c.db != 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = c.conn.Select(ctx, c.db).Err()
	}
}

func (c *redisClient) Use(ctx context.Context, database string) error {
	n, err := strconv.Atoi(database)
	if err != nil || n < 0 {
		return errors.New("Redis 的库编号必须是非负整数")
	}
	if err := c.conn.Select(ctx, n).Err(); err != nil {
		return err
	}
	c.db = n
	return nil
}

// Browse 按模式扫描键（最多 500 个），附带类型
func (c *redisClient) Browse(ctx context.Context, req BrowseRequest) ([]Entry, error) {
	if req.Level != "keys" {
		return nil, errors.New("不支持的浏览层级")
	}
	pattern := req.Pattern
	if pattern == "" {
		pattern = "*"
	}
	var keys []string
	var cursor uint64
	for i := 0; i < 50 && len(keys) < 500; i++ {
		batch, next, err := c.conn.Scan(ctx, cursor, pattern, 200).Result()
		if err != nil {
			return nil, err
		}
		keys = append(keys, batch...)
		cursor = next
		if cursor == 0 {
			break
		}
	}
	if len(keys) > 500 {
		keys = keys[:500]
	}
	out := make([]Entry, 0, len(keys))
	if len(keys) == 0 {
		return out, nil
	}
	cmds, err := c.conn.Pipelined(ctx, func(p redis.Pipeliner) error {
		for _, k := range keys {
			p.Type(ctx, k)
		}
		return nil
	})
	if err != nil && !errors.Is(err, redis.Nil) {
		return nil, err
	}
	for i, k := range keys {
		typ := ""
		if sc, ok := cmds[i].(*redis.StatusCmd); ok {
			typ = sc.Val()
		}
		out = append(out, Entry{Name: k, Type: typ})
	}
	return out, nil
}

// formatRedisReply 按 redis-cli 的样式显示回复
func formatRedisReply(v any, indent string) string {
	switch x := v.(type) {
	case nil:
		return "(nil)"
	case string:
		if x == "OK" || x == "PONG" || x == "QUEUED" {
			return x
		}
		s, cut := truncateBytes(x, maxCellBytes)
		if cut {
			s += "…"
		}
		return strconv.Quote(s)
	case int64:
		return "(integer) " + strconv.FormatInt(x, 10)
	case []any:
		if len(x) == 0 {
			return "(empty array)"
		}
		var b strings.Builder
		width := len(strconv.Itoa(len(x)))
		for i, item := range x {
			if i > 0 {
				b.WriteString("\n" + indent)
			}
			prefix := fmt.Sprintf("%*d) ", width, i+1)
			b.WriteString(prefix)
			b.WriteString(formatRedisReply(item, indent+strings.Repeat(" ", len(prefix))))
			if i >= 999 {
				b.WriteString(fmt.Sprintf("\n%s… (%d)", indent, len(x)))
				break
			}
		}
		return b.String()
	case redis.Error:
		return "(error) " + x.Error()
	default:
		return fmt.Sprint(x)
	}
}

// SplitRedisArgs 按 redis-cli 的规则拆分命令行：空白分隔，支持双引号（含 \n \t \xHH 等转义）和单引号
func SplitRedisArgs(line string) ([]string, error) {
	var args []string
	i := 0
	for {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r' || line[i] == '\n') {
			i++
		}
		if i >= len(line) {
			return args, nil
		}
		var b strings.Builder
		inDouble, inSingle := false, false
		for ; i < len(line); i++ {
			ch := line[i]
			switch {
			case inDouble:
				if ch == '\\' && i+1 < len(line) {
					i++
					switch line[i] {
					case 'n':
						b.WriteByte('\n')
					case 'r':
						b.WriteByte('\r')
					case 't':
						b.WriteByte('\t')
					case 'b':
						b.WriteByte('\b')
					case 'a':
						b.WriteByte('\a')
					case 'x':
						if i+2 < len(line) {
							if n, err := strconv.ParseUint(line[i+1:i+3], 16, 8); err == nil {
								b.WriteByte(byte(n))
								i += 2
								continue
							}
						}
						b.WriteByte('x')
					default:
						b.WriteByte(line[i])
					}
				} else if ch == '"' {
					if i+1 < len(line) && line[i+1] != ' ' && line[i+1] != '\t' {
						return nil, errors.New("引号后面必须是空白")
					}
					inDouble = false
				} else {
					b.WriteByte(ch)
				}
			case inSingle:
				if ch == '\\' && i+1 < len(line) && line[i+1] == '\'' {
					i++
					b.WriteByte('\'')
				} else if ch == '\'' {
					if i+1 < len(line) && line[i+1] != ' ' && line[i+1] != '\t' {
						return nil, errors.New("引号后面必须是空白")
					}
					inSingle = false
				} else {
					b.WriteByte(ch)
				}
			default:
				if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
					goto done
				}
				if ch == '"' {
					inDouble = true
				} else if ch == '\'' {
					inSingle = true
				} else {
					b.WriteByte(ch)
				}
			}
		}
		if inDouble || inSingle {
			return nil, errors.New("引号没有闭合")
		}
	done:
		args = append(args, b.String())
	}
}
