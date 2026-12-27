// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"
	"time"

	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/dto"
	"next-terminal/server/model"
)

var SessionRepository = new(sessionRepository)

type sessionRepository struct {
	baseRepository
}

func (r sessionRepository) Find(c context.Context, pageIndex, pageSize int, status, userId, clientIp, assetId, protocol, reviewed string) (results []model.SessionForPage, total int64, err error) {

	db := r.GetDB(c)
	var params []interface{}

	params = append(params, status)

	itemSql := "SELECT s.id,s.mode, s.protocol,s.recording, s.recording_expired, s.connection_id, s.asset_id, s.creator, s.client_ip, s.width, s.height, s.ip, s.port, s.username, s.status, s.connected_time, s.disconnected_time,s.code,s.reviewed, s.message,s.command_count, a.name AS asset_name, u.nickname AS creator_name FROM sessions s " +
		"LEFT JOIN assets a ON s.asset_id = a.id " +
		"LEFT JOIN users u ON s.creator = u.id " +
		"WHERE s.STATUS = ? "
	countSql := "select count(*) from sessions as s where s.status = ? "

	if len(userId) > 0 {
		itemSql += " and s.creator = ?"
		countSql += " and s.creator = ?"
		params = append(params, userId)
	}

	if len(clientIp) > 0 {
		itemSql += " and s.client_ip like ?"
		countSql += " and s.client_ip like ?"
		params = append(params, "%"+clientIp+"%")
	}

	if len(assetId) > 0 {
		itemSql += " and s.asset_id = ?"
		countSql += " and s.asset_id = ?"
		params = append(params, assetId)
	}

	if len(protocol) > 0 {
		itemSql += " and s.protocol = ?"
		countSql += " and s.protocol = ?"
		params = append(params, protocol)
	}

	if reviewed != "" {
		bReviewed := reviewed == "true"
		itemSql += " and s.reviewed = ?"
		countSql += " and s.reviewed = ?"
		params = append(params, bReviewed)
	}

	// 原始 SQL 不经过组织作用域插件，手工加组织条件（docs/MULTI_ORG.md）
	orgSql, orgArgs, err := orgFilter(c, "s.org_id")
	if err != nil {
		return nil, 0, err
	}
	itemSql += orgSql
	countSql += orgSql
	params = append(params, orgArgs...)

	db.Raw(countSql, params...).Find(&total)

	params = append(params, (pageIndex-1)*pageSize, pageSize)
	itemSql += " order by s.connected_time desc LIMIT ?, ?"

	err = db.Raw(itemSql, params...).Find(&results).Error

	if results == nil {
		results = make([]model.SessionForPage, 0)
	}
	return
}

func (r sessionRepository) FindByStatus(c context.Context, status string) (o []model.Session, err error) {
	err = r.GetDB(c).Where("status = ?", status).Find(&o).Error
	return
}

func (r sessionRepository) FindByStatusIn(c context.Context, statuses []string) (o []model.Session, err error) {
	err = r.GetDB(c).Where("status in ?", statuses).Find(&o).Error
	return
}

func (r sessionRepository) FindOutTimeSessions(c context.Context, dayLimit int) (o []model.Session, err error) {
	limitTime := time.Now().Add(time.Duration(-dayLimit*24) * time.Hour)
	err = r.GetDB(c).Where("status = ? and connected_time < ?", nt.Disconnected, limitTime).Find(&o).Error
	return
}

// FindExpiredRecordingIds 已结束、超过保留天数且仍有录像的会话
func (r sessionRepository) FindExpiredRecordingIds(c context.Context, dayLimit int) (ids []string, err error) {
	limitTime := time.Now().Add(time.Duration(-dayLimit*24) * time.Hour)
	err = r.GetDB(c).Model(&model.Session{}).Where("status = ? and connected_time < ? and recording <> '' and recording <> '-'", nt.Disconnected, limitTime).
		Pluck("id", &ids).Error
	return
}

// MarkRecordingExpired 录像已按保留时长删除
func (r sessionRepository) MarkRecordingExpired(c context.Context, id string) error {
	return r.GetDB(c).Model(&model.Session{}).Where("id = ?", id).Updates(map[string]interface{}{"recording": "-", "recording_expired": true}).Error
}

func (r sessionRepository) Create(c context.Context, o *model.Session) (err error) {
	err = r.GetDB(c).Create(o).Error
	return
}

// FilterIds ids 中属于 c 所在组织（全部组织视图下为全部）的会话 ID
func (r sessionRepository) FilterIds(c context.Context, ids []string) (o []string, err error) {
	if len(ids) == 0 {
		return nil, nil
	}
	err = r.GetDB(c).Model(&model.Session{}).Where("id in ?", ids).Pluck("id", &o).Error
	return
}

func (r sessionRepository) FindById(c context.Context, id string) (o model.Session, err error) {
	err = r.GetDB(c).Where("id = ?", id).First(&o).Error
	return
}

func (r sessionRepository) FindByConnectionId(c context.Context, connectionId string) (o model.Session, err error) {
	err = r.GetDB(c).Where("connection_id = ?", connectionId).First(&o).Error
	return
}

func (r sessionRepository) UpdateById(c context.Context, o *model.Session, id string) error {
	o.ID = id
	return r.GetDB(c).Updates(o).Error
}

// MarkConnected 只把仍未连接的会话改成已连接。行已被取消删除时返回 false，调用方必须关掉已经拨出的隧道。
func (r sessionRepository) MarkConnected(c context.Context, id string, patch *model.Session) (bool, error) {
	patch.Status = nt.Connected
	res := r.GetDB(c).Model(&model.Session{}).Where("id = ? AND status = ?", id, nt.NoConnect).Updates(patch)
	if res.Error == nil && res.RowsAffected > 0 {
		if s, err := r.FindById(c, id); err == nil {
			AuditOutboxRepository.addSession(c, "start", s)
		}
	}
	return res.RowsAffected > 0, res.Error
}

func (r sessionRepository) UpdateWindowSizeById(c context.Context, width, height int, id string) error {
	session := model.Session{}
	session.Width = width
	session.Height = height

	return r.UpdateById(c, &session, id)
}

func (r sessionRepository) DeleteById(c context.Context, id string) error {
	return r.GetDB(c).Where("id = ?", id).Delete(&model.Session{}).Error
}

// DisconnectIfUnused 仅把仍处于未连接的会话标为已断开并清除凭证。
// 已连接的会话不受影响（返回 false）。
// 从未连上的会话没有录像，标为已审计，不进待审计队列。
func (r sessionRepository) DisconnectIfUnused(c context.Context, id string, code int, reason string) (bool, error) {
	// 原始 SQL 不经过作用域插件，手工加组织条件（docs/MULTI_ORG.md 第 4 节）
	orgSql, orgArgs, err := orgFilter(c, "org_id")
	if err != nil {
		return false, err
	}
	args := append([]interface{}{nt.Disconnected, code, reason, common.NowJsonTime(), id, nt.NoConnect}, orgArgs...)
	res := r.GetDB(c).Exec(
		"UPDATE sessions SET status = ?, code = ?, message = ?, disconnected_time = ?, reviewed = true, password = '-', private_key = '-', passphrase = '-' WHERE id = ? AND status = ?"+orgSql,
		args...,
	)
	return res.RowsAffected > 0, res.Error
}

// DeleteIfUnused 删除仍处于未连接的会话。已连接或已断开的不删。
func (r sessionRepository) DeleteIfUnused(c context.Context, id string) (bool, error) {
	orgSql, orgArgs, err := orgFilter(c, "org_id")
	if err != nil {
		return false, err
	}
	res := r.GetDB(c).Exec("DELETE FROM sessions WHERE id = ? AND status = ?"+orgSql, append([]interface{}{id, nt.NoConnect}, orgArgs...)...)
	if res.Error != nil || res.RowsAffected == 0 {
		return false, res.Error
	}
	if err := SessionCommandRepository.DeleteBySessionId(c, id); err != nil {
		return false, err
	}
	return true, nil
}

func (r sessionRepository) DeleteByStatus(c context.Context, status string) error {
	return r.GetDB(c).Where("status = ?", status).Delete(&model.Session{}).Error
}

func (r sessionRepository) CountOnlineSession(c context.Context) (total int64, err error) {
	err = r.GetDB(c).Where("status = ?", nt.Connected).Find(&model.Session{}).Count(&total).Error
	return
}

func (r sessionRepository) CountOfflineSession(c context.Context) (total int64, err error) {
	err = r.GetDB(c).Where("status = ?", nt.Disconnected).Find(&model.Session{}).Count(&total).Error
	return
}

func (r sessionRepository) EmptyPassword(c context.Context) error {
	orgSql, orgArgs, err := orgFilter(c, "org_id")
	if err != nil {
		return err
	}
	sql := "update sessions set password = '-',private_key = '-', passphrase = '-' where 1=1" + orgSql
	return r.GetDB(c).Exec(sql, orgArgs...).Error
}

func (r sessionRepository) CountByStatus(c context.Context, status string) (total int64, err error) {
	err = r.GetDB(c).Find(&model.Session{}).Where("status = ?", status).Count(&total).Error
	return
}

func (r sessionRepository) UpdateReadByIds(c context.Context, reviewed bool, ids []string) error {
	return r.GetDB(c).Model(&model.Session{}).Where("id in ?", ids).Update("reviewed", reviewed).Error
}

func (r sessionRepository) FindAllUnReviewed(c context.Context) (o []model.Session, err error) {
	err = r.GetDB(c).Where("reviewed = false or reviewed is null").Find(&o).Error
	return
}

func (r sessionRepository) UpdateMode(c context.Context) error {
	orgSql, orgArgs, err := orgFilter(c, "org_id")
	if err != nil {
		return err
	}
	sql := "update sessions set mode = 'native' where mode = 'naive'" + orgSql
	return r.GetDB(c).Exec(sql, orgArgs...).Error
}

func (r sessionRepository) CountWithGroupByLoginTime(c context.Context, t time.Time) (counter []dto.DateCounter, err error) {
	// 按天统计被访问过的资产数（原来统计的是会话数）
	day := localDate("connected_time")
	err = r.GetDB(c).Table("sessions").Select(day+" as date, count(distinct asset_id) as value").Where("connected_time >= ?", t).Group(day).Scan(&counter).Error
	return
}
