// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"

	"next-terminal/server/model"
)

var LicenseStateRepository = new(licenseStateRepository)

type licenseStateRepository struct {
	baseRepository
}

const licenseStateID = "current"

func (r licenseStateRepository) Get(c context.Context) (o model.LicenseState, err error) {
	err = r.GetDB(c).Where("id = ?", licenseStateID).First(&o).Error
	return
}

// Save 写入（覆盖）唯一的一行
func (r licenseStateRepository) Save(c context.Context, m *model.LicenseState) error {
	m.ID = licenseStateID
	return r.GetDB(c).Save(m).Error
}

func (r licenseStateRepository) UpdateLastSeen(c context.Context, unix int64) error {
	return r.GetDB(c).Model(&model.LicenseState{}).Where("id = ? and last_seen_time < ?", licenseStateID, unix).
		Update("last_seen_time", unix).Error
}
