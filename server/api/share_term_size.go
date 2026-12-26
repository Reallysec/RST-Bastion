// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"encoding/json"
	"sync"

	"next-terminal/server/dto"
	"next-terminal/server/global/session"
)

// shareTermSizes 在线字符终端的当前尺寸（列、行），加入者按它设置自己的终端
var shareTermSizes sync.Map

// NotifyShareResize 字符终端尺寸变化：记下来并通知加入者（内置 SSH 也调用）
func NotifyShareResize(live *session.Session, cols, rows int) {
	if live == nil || cols <= 0 || rows <= 0 {
		return
	}
	shareTermSizes.Store(live.ID, [2]int{cols, rows})
	ps := live.Participants()
	if len(ps) == 0 {
		return
	}
	b, _ := json.Marshal(dto.WindowSize{Cols: cols, Rows: rows})
	msg := dto.NewMessage(Resize, string(b))
	for _, p := range ps {
		if p.Conn != nil {
			_ = p.Conn.WriteMessage(msg)
		}
	}
}

func notifyShareResize(live *session.Session, cols, rows int) {
	NotifyShareResize(live, cols, rows)
}

// ForgetShareTermSize 会话结束时清理
func ForgetShareTermSize(sessionId string) {
	shareTermSizes.Delete(sessionId)
}

func shareTermSize(sessionId string) (int, int) {
	if v, ok := shareTermSizes.Load(sessionId); ok {
		s := v.([2]int)
		return s[0], s[1]
	}
	return 80, 24
}
