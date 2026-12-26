// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"context"

	"next-terminal/server/branding"
	"next-terminal/server/license"
	"next-terminal/server/repository"

	"github.com/labstack/echo/v4"
)

type LicenseApi struct{}

// LicenseStatusResponse 授权页的数据：当前授权、用量与本机指纹
type LicenseStatusResponse struct {
	license.Status
	Usage struct {
		Assets int64 `json:"assets"`
		Users  int64 `json:"users"`
	} `json:"usage"`
	Fingerprint      string `json:"fingerprint,omitempty"`
	FingerprintError string `json:"fingerprintError,omitempty"`
	Version          string `json:"version"`
}

// NewLicenseStatus 由当前授权生成授权页的数据
func NewLicenseStatus(c context.Context, s license.Status) (LicenseStatusResponse, error) {
	r := LicenseStatusResponse{Status: s, Version: branding.Release}
	var err error
	if r.Usage.Assets, err = repository.AssetRepository.Count(c); err != nil {
		return r, err
	}
	if r.Usage.Users, err = repository.UserRepository.Count(c); err != nil {
		return r, err
	}
	if fp, err := license.Fingerprint(); err != nil {
		r.FingerprintError = err.Error()
	} else {
		r.Fingerprint = fp
	}
	return r, nil
}

func (api LicenseApi) LicenseGetEndpoint(c echo.Context) error {
	r, err := NewLicenseStatus(c.Request().Context(), license.Current())
	if err != nil {
		return err
	}
	return Success(c, r)
}
