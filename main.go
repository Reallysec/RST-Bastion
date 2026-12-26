// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package main

import (
	"next-terminal/server/app"

	"github.com/labstack/gommon/log"
)

func main() {
	err := app.Run()
	if err != nil {
		log.Fatal(err)
	}
}
