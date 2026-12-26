// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package guacamole

import "testing"

func TestInstructionLengthsAreRuneCounts(t *testing.T) {
	ins := NewInstruction("connect", "用户", "a,b.c")
	got := ins.String()
	want := "7.connect,2.用户,5.a,b.c;"
	if got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
}

func TestInstructionParseRoundTrip(t *testing.T) {
	in := NewInstruction("args", "VERSION_1_5_0", "host.name", "a,b", "中文")
	var p Instruction
	out := p.Parse(in.String())
	if out.Opcode != "args" || len(out.Args) != 4 || out.Args[1] != "host.name" || out.Args[2] != "a,b" || out.Args[3] != "中文" {
		t.Fatalf("Parse = %+v", out)
	}
	if bad := p.Parse("x.y;"); bad.Opcode != "" {
		t.Fatalf("malformed parsed as %+v", bad)
	}
}
