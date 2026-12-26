// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dto

type ExternalSession struct {
	AssetId    string `json:"assetId"`
	FileSystem string `json:"fileSystem"`
	Upload     string `json:"upload"`
	Download   string `json:"download"`
	Delete     string `json:"delete"`
	Rename     string `json:"rename"`
	Edit       string `json:"edit"`
}
