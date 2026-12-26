// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package nt

import "errors"

var (
	ErrNameAlreadyUsed  = errors.New("name already used")
	ErrPermissionDenied = errors.New("permission denied")
)
