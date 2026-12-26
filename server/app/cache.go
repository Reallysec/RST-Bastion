// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package app

import (
	"next-terminal/server/global/cache"
	"next-terminal/server/service"
)

func setupCache() {
	cache.TokenManager.OnEvicted(service.UserService.OnEvicted)
}
