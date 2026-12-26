// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package term

import (
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	maxLineRunes   = 8192
	maxCommandRows = 100
)

// CommandRecorder 从终端的输入输出中还原用户执行的命令。
//
// 命令内容取自远端回显，而不是按键：Tab 补全、方向键调出历史、Ctrl+R 搜索都以最终显示为准，
// 关闭回显的密码输入不会被记录。按下回车后，等到回显的换行时取当前行，去掉命令提示符即为命令。
// 提示符取自用户在这一行开始输入时光标前的内容。
//
// 已知限制：全屏程序（vim、top、tmux 等使用备用屏幕的）中的输入不记录；
// 一次粘贴多行（非括号粘贴模式）时，第一行之后的行按粘贴内容原样记录。
type CommandRecorder struct {
	mu       sync.Mutex
	onCmd    func(user, cmd string)
	cols     int
	line     []rune
	cursor   int
	wrapNext bool // 光标停在行尾，下一个字符才换行（与 xterm 的 pending wrap 一致）
	rows     []string

	esc      int // 0 无 1 ESC 2 CSI 3 OSC 4 ESC 后再跳过一个字符
	escParam []byte
	oscEsc   bool

	altScreen  bool
	boundary   bool // 等待新命令的第一次输入
	prompt     string
	lastPrompt string
	pending    bool // 已按回车，等待回显换行
	// pendingUser 按下这次回车的用户（共享会话里可能是加入者），回显换行时识别出的命令记在他名下，
	// 而不是识别时最近一次按回车的人
	pendingUser string
	typeahead   bool // 等待回显时用户又输入了内容，下一条命令的提示符不可靠
	pasting     bool
	queued      []queuedCmd
	inputEsc    int
	inputParam  []byte
}

// queuedCmd 一次粘贴多行时第二行起的命令，与输入它的用户
type queuedCmd struct {
	user string
	line string
}

func NewCommandRecorder(cols int, onCmd func(string)) *CommandRecorder {
	return NewCommandRecorderBy(cols, func(_, cmd string) {
		if onCmd != nil {
			onCmd(cmd)
		}
	})
}

// NewCommandRecorderBy 同 NewCommandRecorder，onCmd 同时收到执行命令的用户（InputBy 传入的 user）
func NewCommandRecorderBy(cols int, onCmd func(user, cmd string)) *CommandRecorder {
	if cols <= 0 {
		cols = 80
	}
	return &CommandRecorder{cols: cols, onCmd: onCmd, boundary: true}
}

func (r *CommandRecorder) Resize(cols int) {
	if cols <= 0 {
		return
	}
	r.mu.Lock()
	r.cols = cols
	r.mu.Unlock()
}

// Input 处理用户输入。
func (r *CommandRecorder) Input(p []byte) {
	r.InputBy("", p)
}

// InputBy 处理 user 的输入：这次输入里的回车提交的命令记在 user 名下
func (r *CommandRecorder) InputBy(user string, p []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.altScreen {
		return
	}
	if r.pending {
		r.typeahead = true
	} else if r.flushQueued(); r.boundary {
		r.prompt = string(r.line[:r.cursor])
		r.boundary = false
	}

	var pasted []string // 一次输入里第二个及之后的回车前的行
	var cur strings.Builder
	enters := 0
	s := string(p)
	for i := 0; i < len(s); {
		c, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch r.inputEsc {
		case 1:
			if c == '[' {
				r.inputEsc = 2
				r.inputParam = r.inputParam[:0]
			} else {
				r.inputEsc = 0
			}
			continue
		case 2:
			if c >= 0x40 && c <= 0x7e {
				r.inputEsc = 0
				if c == '~' {
					switch string(r.inputParam) {
					case "200":
						r.pasting = true
					case "201":
						r.pasting = false
					}
				}
			} else {
				r.inputParam = append(r.inputParam, byte(c))
			}
			continue
		}
		switch {
		case c == 0x1b:
			r.inputEsc = 1
		case c == 0x03: // Ctrl+C 放弃当前行
			r.pending = false
			r.typeahead = false
			r.rows = nil
			r.boundary = true
			enters = 0
			pasted = nil
			cur.Reset()
		case c == '\r' || c == '\n':
			if c == '\n' && i >= 2 && s[i-2] == '\r' {
				continue
			}
			if r.pasting {
				// 括号粘贴里的换行不会执行，由回显按多行命令处理
				continue
			}
			if enters > 0 {
				if line := strings.TrimSpace(cur.String()); line != "" {
					pasted = append(pasted, line)
				}
			}
			cur.Reset()
			enters++
		case c >= 0x20 && c != 0x7f:
			cur.WriteRune(c)
		}
	}
	if enters > 0 && !r.pending {
		r.pending = true
		r.pendingUser = user
	}
	// 后面的行等第一行从回显里取到后再记录，保持顺序
	for _, line := range pasted {
		r.queued = append(r.queued, queuedCmd{user: user, line: line})
	}
}

func (r *CommandRecorder) flushQueued() {
	for _, q := range r.queued {
		r.emit(q.user, q.line)
	}
	r.queued = nil
}

// Output 处理远端输出。
func (r *CommandRecorder) Output(p []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := string(p)
	for _, c := range s {
		r.outRune(c)
	}
}

func (r *CommandRecorder) outRune(c rune) {
	switch r.esc {
	case 1:
		switch c {
		case '[':
			r.esc = 2
			r.escParam = r.escParam[:0]
		case ']':
			r.esc = 3
			r.oscEsc = false
		case '(', ')', '*', '+', '#', '%':
			r.esc = 4
		default:
			r.esc = 0
		}
		return
	case 2:
		if c >= 0x40 && c <= 0x7e {
			r.esc = 0
			r.csi(c, string(r.escParam))
		} else if len(r.escParam) < 32 {
			r.escParam = append(r.escParam, byte(c))
		}
		return
	case 3:
		if c == 0x07 || (r.oscEsc && c == '\\') {
			r.esc = 0
		}
		r.oscEsc = c == 0x1b
		return
	case 4:
		r.esc = 0
		return
	}

	switch c {
	case 0x1b:
		r.esc = 1
	case '\n':
		r.newline()
	case '\r':
		r.unwrap()
		r.cursor -= r.cursor % r.cols
	case '\b':
		r.unwrap()
		if r.cursor > 0 {
			r.cursor--
		}
	case '\t':
		r.unwrap()
		r.moveTo(r.cursor + 8 - r.cursor%8)
	default:
		if c < 0x20 || c == 0x7f {
			return
		}
		r.wrapNext = false
		if r.cursor >= maxLineRunes {
			return
		}
		r.moveTo(r.cursor)
		if r.cursor < len(r.line) {
			r.line[r.cursor] = c
		} else {
			r.line = append(r.line, c)
		}
		r.cursor++
		if r.cursor%r.cols == 0 {
			r.wrapNext = true
		}
	}
}

// unwrap 在光标移动前把 pending wrap 的位置还原到本行最后一列
func (r *CommandRecorder) unwrap() {
	if r.wrapNext {
		r.wrapNext = false
		r.cursor--
	}
}

// moveTo 移动光标，越过行尾时补空格
func (r *CommandRecorder) moveTo(pos int) {
	if pos < 0 {
		pos = 0
	}
	if pos > maxLineRunes {
		pos = maxLineRunes
	}
	for len(r.line) < pos {
		r.line = append(r.line, ' ')
	}
	r.cursor = pos
}

func (r *CommandRecorder) csi(final rune, param string) {
	private := strings.HasPrefix(param, "?")
	if private {
		if final == 'h' || final == 'l' {
			for _, p := range strings.Split(param[1:], ";") {
				if p == "1049" || p == "47" || p == "1047" {
					r.setAltScreen(final == 'h')
				}
			}
		}
		return
	}
	n := 1
	if v, err := strconv.Atoi(strings.Split(param, ";")[0]); err == nil && v > 0 {
		n = v
	}
	r.unwrap()
	switch final {
	case 'D':
		r.moveTo(r.cursor - n)
	case 'C':
		r.moveTo(r.cursor + n)
	case 'A':
		r.moveTo(r.cursor - n*r.cols)
	case 'B':
		r.moveTo(r.cursor + n*r.cols)
	case 'G':
		r.moveTo(r.cursor - r.cursor%r.cols + n - 1)
	case 'K':
		switch param {
		case "", "0":
			if r.cursor < len(r.line) {
				r.line = r.line[:r.cursor]
			}
		case "1":
			for i := 0; i <= r.cursor && i < len(r.line); i++ {
				r.line[i] = ' '
			}
		case "2":
			r.line = r.line[:0]
		}
	case 'P':
		if r.cursor < len(r.line) {
			end := r.cursor + n
			if end > len(r.line) {
				end = len(r.line)
			}
			r.line = append(r.line[:r.cursor], r.line[end:]...)
		}
	case 'X':
		for i := r.cursor; i < r.cursor+n && i < len(r.line); i++ {
			r.line[i] = ' '
		}
	case '@':
		if r.cursor < len(r.line) && len(r.line)+n <= maxLineRunes {
			blank := []rune(strings.Repeat(" ", n))
			r.line = append(r.line[:r.cursor], append(blank, r.line[r.cursor:]...)...)
		}
	}
}

func (r *CommandRecorder) setAltScreen(on bool) {
	r.altScreen = on
	r.pending = false
	r.typeahead = false
	r.rows = nil
	r.line = r.line[:0]
	r.cursor = 0
	r.wrapNext = false
	r.boundary = true
}

func (r *CommandRecorder) newline() {
	cur := string(r.line)
	r.line = r.line[:0]
	r.cursor = 0
	r.wrapNext = false
	if r.altScreen {
		return
	}
	if r.pending {
		r.pending = false
		rows := append(r.rows, cur)
		r.rows = nil
		r.emit(r.pendingUser, r.strip(strings.Join(rows, "\n")))
		r.flushQueued()
		r.lastPrompt = r.prompt
		if r.typeahead {
			// 用户已经开始输入下一条命令，提示符没能在输入前取到
			r.typeahead = false
			r.boundary = false
			r.prompt = ""
		} else {
			r.boundary = true
		}
		return
	}
	if !r.boundary && len(r.rows) < maxCommandRows {
		// 用户正在输入的命令跨了多行（如括号粘贴的多行内容）
		r.rows = append(r.rows, cur)
		return
	}
	r.rows = nil
}

func (r *CommandRecorder) strip(line string) string {
	switch {
	case r.prompt != "" && strings.HasPrefix(line, r.prompt):
		line = line[len(r.prompt):]
	case r.lastPrompt != "" && strings.HasPrefix(line, r.lastPrompt):
		line = line[len(r.lastPrompt):]
	}
	return strings.TrimSpace(line)
}

func (r *CommandRecorder) emit(user, cmd string) {
	if cmd == "" || r.onCmd == nil {
		return
	}
	r.onCmd(user, cmd)
}

// CurrentLine 返回用户正在输入、尚未执行的命令（取自远端回显，已去掉提示符）。
// 在全屏程序（vim、top 等）中返回 ok=false：此时的输入不是 shell 命令。
func (r *CommandRecorder) CurrentLine() (line string, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.altScreen {
		return "", false
	}
	if r.boundary {
		// 这一行还没有输入：当前行只有提示符
		return "", true
	}
	rows := append(append([]string{}, r.rows...), string(r.line))
	prompt := r.prompt
	if prompt != "" && strings.HasPrefix(rows[0], prompt) {
		rows[0] = rows[0][len(prompt):]
	}
	return strings.TrimSpace(strings.Join(rows, "\n")), true
}
