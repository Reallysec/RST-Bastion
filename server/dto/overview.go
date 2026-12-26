// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dto

type DateCounter struct {
	Date  string `json:"date"`
	Value uint64 `json:"value"`
	Type  string `json:"type"`
}
