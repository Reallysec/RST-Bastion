// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"

	"next-terminal/server/common/nt"
	"next-terminal/server/global/session"
	"next-terminal/server/utils"

	"github.com/redis/go-redis/v9"
)

// 事务中有命令被拦截：EXEC 时整个事务放弃（上游收到 DISCARD 而不是 EXEC），客户端收到 EXECABORT
func TestRedisMultiAbortsWhenCommandDenied(t *testing.T) {
	l := testLive(mustGuard(t, reRule(`^DEL\b`, "reject")))
	l.Session.ID, l.Session.Protocol = utils.UUID(), nt.Redis
	session.GlobalSessionManager.Add(&session.Session{ID: l.Session.ID})
	defer session.GlobalSessionManager.Del(l.Session.ID)

	client, proxySide := net.Pipe()
	upProxy, upServer := net.Pipe()
	defer client.Close()
	defer upServer.Close()

	got := make(chan []string, 1)
	go func() { // 假的 Redis
		var seen []string
		r := bufio.NewReader(upServer)
		for {
			args, err := readRedisCommand(r, redisAuthed)
			if err != nil {
				got <- seen
				return
			}
			name := strings.ToUpper(string(args[0]))
			seen = append(seen, name)
			reply := "+QUEUED\r\n"
			if name == "MULTI" || name == "DISCARD" {
				reply = "+OK\r\n"
			} else if name == "EXEC" {
				reply = "*1\r\n+OK\r\n"
			}
			_, _ = upServer.Write([]byte(reply))
		}
	}()
	done := make(chan struct{})
	go func() {
		relayRedis(l, proxySide, bufio.NewReader(proxySide), bufio.NewWriter(proxySide), upProxy, bufio.NewReader(upProxy))
		_ = upProxy.Close()
		close(done)
	}()

	cr := bufio.NewReader(client)
	send := func(args ...string) string {
		b := make([][]byte, len(args))
		for i, a := range args {
			b[i] = []byte(a)
		}
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := client.Write(encodeRedisCommand(b)); err != nil {
			t.Fatal(err)
		}
		line, err := cr.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(line)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"MULTI"}, "+OK"},
		{[]string{"SET", "a", "1"}, "+QUEUED"},
		{[]string{"DEL", "a"}, "-ERR"},
		{[]string{"EXEC"}, "-EXECABORT"},
		// 之后的事务不受影响
		{[]string{"MULTI"}, "+OK"},
		{[]string{"SET", "b", "1"}, "+QUEUED"},
		{[]string{"EXEC"}, "*1"},
	} {
		if r := send(c.args...); !strings.HasPrefix(r, c.want) {
			t.Fatalf("%v: %q", c.args, r)
		}
		if c.want == "*1" {
			_, _ = cr.ReadString('\n')
		}
	}
	_ = client.Close()
	<-done
	seen := <-got
	if strings.Join(seen, ",") != "MULTI,SET,DISCARD,MULTI,SET,EXEC" {
		t.Fatalf("upstream saw %v", seen)
	}
}

// 网页客户端：同一条连接上保持事务状态，被拦截的命令同样让整个事务放弃
func TestRedisWebMultiAbortsWhenCommandDenied(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	seen := make(chan string, 16)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		for {
			args, err := readRedisCommand(r, redisAuthed)
			if err != nil {
				return
			}
			name := strings.ToUpper(string(args[0]))
			reply := "+QUEUED\r\n"
			switch name {
			case "SET":
			case "MULTI", "DISCARD":
				reply = "+OK\r\n"
			case "EXEC":
				reply = "*1\r\n+OK\r\n"
			default: // 连接时的握手等
				_, _ = c.Write([]byte("-ERR unknown command\r\n"))
				continue
			}
			seen <- name
			_, _ = c.Write([]byte(reply))
		}
	}()
	rc := &redisClient{client: redis.NewClient(&redis.Options{Addr: ln.Addr().String(), Protocol: 2, PoolSize: 1, MaxRetries: -1, DisableIdentity: true})}
	rc.conn = rc.client.Conn()
	defer rc.Close()
	ctx := tctx
	run := func(args ...string) *Result {
		res, err := rc.ExecArgs(ctx, strings.Join(args, " "), args, Limits{MaxRows: 10, MaxBytes: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	run("MULTI")
	run("SET", "a", "1")
	rc.Denied() // web.exec 拦截了 DEL a
	if res := run("EXEC"); res.Kind != "error" || !strings.Contains(res.Error, "EXECABORT") {
		t.Fatalf("exec: %+v", res)
	}
	run("MULTI")
	if res := run("EXEC"); res.Kind == "error" {
		t.Fatalf("next transaction: %+v", res)
	}
	var names []string
	for len(names) < 5 {
		select {
		case n := <-seen:
			names = append(names, n)
		case <-time.After(2 * time.Second):
			t.Fatalf("upstream saw %v", names)
		}
	}
	if strings.Join(names, ",") != "MULTI,SET,DISCARD,MULTI,EXEC" {
		t.Fatalf("upstream saw %v", names)
	}
}
