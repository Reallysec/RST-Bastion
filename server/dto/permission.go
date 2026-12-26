// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dto

type TreeMenu struct {
	Title    string     `json:"title"`
	Key      string     `json:"key"`
	Children []TreeMenu `json:"children"`
}
