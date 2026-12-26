// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"
	"time"

	"next-terminal/server/model"
)

var SessionShareRepository = new(sessionShareRepository)

type sessionShareRepository struct {
	baseRepository
}

func (r sessionShareRepository) Create(c context.Context, o *model.SessionShare) error {
	return r.GetDB(c).Create(o).Error
}

func (r sessionShareRepository) FindById(c context.Context, id string) (o model.SessionShare, err error) {
	err = r.GetDB(c).Where("id = ?", id).First(&o).Error
	return
}

func (r sessionShareRepository) FindByCode(c context.Context, code string) (o model.SessionShare, err error) {
	err = r.GetDB(c).Where("code = ?", code).First(&o).Error
	return
}

func (r sessionShareRepository) FindBySessionId(c context.Context, sessionId string) (o []model.SessionShare, err error) {
	err = r.GetDB(c).Where("session_id = ?", sessionId).Order("created desc").Find(&o).Error
	return
}

// FindActiveForUser 邀请了 userId、仍处于共享中且未到期的记录（users 是逗号分隔的 ID，调用方再精确核对）
func (r sessionShareRepository) FindActiveForUser(c context.Context, userId string) (o []model.SessionShare, err error) {
	err = r.GetDB(c).Where("status = ? AND expires_at > ? AND users like ? escape '!'", model.ShareStatusActive, time.Now(), "%"+likeEscaper.Replace(userId)+"%").
		Order("created desc").Find(&o).Error
	return
}

// FindConnectedSessionIds 用户创建的、数据库中为已连接的会话 ID
func (r sessionShareRepository) FindConnectedSessionIds(c context.Context, creator string) (ids []string, err error) {
	err = r.GetDB(c).Model(&model.Session{}).Where("creator = ? AND status = ?", creator, "connected").Pluck("id", &ids).Error
	return
}

// FindSessionsByIds 批量读取会话
func (r sessionShareRepository) FindSessionsByIds(c context.Context, ids []string) (o []model.Session, err error) {
	if len(ids) == 0 {
		return nil, nil
	}
	err = r.GetDB(c).Where("id in ?", ids).Find(&o).Error
	return
}

// FindAssetNames 批量读取资产名称
func (r sessionShareRepository) FindAssetNames(c context.Context, ids []string) (map[string]string, error) {
	out := map[string]string{}
	if len(ids) == 0 {
		return out, nil
	}
	var rows []struct{ ID, Name string }
	if err := r.GetDB(c).Model(&model.Asset{}).Select("id, name").Where("id in ?", ids).Scan(&rows).Error; err != nil {
		return out, err
	}
	for _, a := range rows {
		out[a.ID] = a.Name
	}
	return out, nil
}

// FindActive 仍处于共享中的记录（是否过期、会话是否在线由调用方判断）
func (r sessionShareRepository) FindActive(c context.Context) (o []model.SessionShare, err error) {
	err = r.GetDB(c).Where("status = ?", model.ShareStatusActive).Order("created desc").Find(&o).Error
	return
}

func (r sessionShareRepository) UpdateColumns(c context.Context, id string, values map[string]interface{}) error {
	return r.GetDB(c).Model(&model.SessionShare{}).Where("id = ?", id).Updates(values).Error
}

// EndBySessionId 会话结束时把仍在共享中的记录标记为已结束，返回受影响的共享
func (r sessionShareRepository) EndBySessionId(c context.Context, sessionId string) ([]model.SessionShare, error) {
	var items []model.SessionShare
	db := r.GetDB(c)
	if err := db.Where("session_id = ? and status = ?", sessionId, model.ShareStatusActive).Find(&items).Error; err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, nil
	}
	err := db.Model(&model.SessionShare{}).Where("session_id = ? and status = ?", sessionId, model.ShareStatusActive).
		Update("status", model.ShareStatusEnded).Error
	return items, err
}

func (r sessionShareRepository) DeleteBySessionId(c context.Context, sessionId string) error {
	db := r.GetDB(c)
	if err := db.Where("session_id = ?", sessionId).Delete(&model.SessionShareEvent{}).Error; err != nil {
		return err
	}
	return db.Where("session_id = ?", sessionId).Delete(&model.SessionShare{}).Error
}

func (r sessionShareRepository) CreateEvent(c context.Context, o *model.SessionShareEvent) error {
	return r.GetDB(c).Create(o).Error
}

func (r sessionShareRepository) FindEventsBySessionId(c context.Context, sessionId string) (o []model.SessionShareEvent, err error) {
	err = r.GetDB(c).Where("session_id = ?", sessionId).Order("created asc").Find(&o).Error
	return
}

// ShareUser 共享对象候选用户（只含公开信息）
type ShareUser struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Nickname string `json:"nickname"`
}

// SearchShareUsers 按用户名或昵称搜索启用状态的用户
func (r sessionShareRepository) SearchShareUsers(c context.Context, keyword string, limit int) (o []ShareUser, err error) {
	db := r.GetDB(c).Model(&model.User{}).Select("id, username, nickname").Where("status <> ?", "disabled")
	if keyword != "" {
		k := "%" + likeEscaper.Replace(keyword) + "%"
		db = db.Where("(username like ? escape '!' or nickname like ? escape '!')", k, k)
	}
	err = db.Order("username asc").Limit(limit).Scan(&o).Error
	return
}

// FindShareUsers 按 ID 读取用户的公开信息
func (r sessionShareRepository) FindShareUsers(c context.Context, ids []string) (o []ShareUser, err error) {
	if len(ids) == 0 {
		return nil, nil
	}
	err = r.GetDB(c).Model(&model.User{}).Select("id, username, nickname").Where("id in ?", ids).Scan(&o).Error
	return
}
