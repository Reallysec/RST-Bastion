// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package utils

import "reflect"

func GetName(repository interface{}) string {
	return reflect.TypeOf(repository).Elem().Name()
}
