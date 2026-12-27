// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"
	"time"

	"next-terminal/server/dto"
	"next-terminal/server/model"
)

var LoginLogRepository = new(loginLogRepository)

type loginLogRepository struct {
	baseRepository
}

func (r loginLogRepository) Find(c context.Context, pageIndex, pageSize int, username, clientIp, state string) (o []model.LoginLog, total int64, err error) {
	m := model.LoginLog{}
	db := r.GetDB(c).Table(m.TableName())
	dbCounter := r.GetDB(c).Table(m.TableName())

	if username != "" {
		db = db.Where("username like ?", "%"+username+"%")
		dbCounter = dbCounter.Where("username like ?", "%"+username+"%")
	}

	if clientIp != "" {
		db = db.Where("client_ip like ?", "%"+clientIp+"%")
		dbCounter = dbCounter.Where("client_ip like ?", "%"+clientIp+"%")
	}

	if state != "" {
		db = db.Where("state = ?", state)
		dbCounter = dbCounter.Where("state = ?", state)
	}

	err = dbCounter.Count(&total).Error
	if err != nil {
		return nil, 0, err
	}

	err = db.Order("login_time desc").Offset((pageIndex - 1) * pageSize).Limit(pageSize).Find(&o).Error
	if o == nil {
		o = make([]model.LoginLog, 0)
	}
	return
}

func (r loginLogRepository) FindAliveLoginLogs(c context.Context) (o []model.LoginLog, err error) {
	err = r.GetDB(c).Where("state = '1' and logout_time is null").Find(&o).Error
	return
}

func (r loginLogRepository) FindAllLoginLogs(c context.Context) (o []model.LoginLog, err error) {
	err = r.GetDB(c).Find(&o).Error
	return
}

func (r loginLogRepository) FindAliveLoginLogsByUsername(c context.Context, username string) (o []model.LoginLog, err error) {
	err = r.GetDB(c).Where("state = '1' and logout_time is null and username = ?", username).Find(&o).Error
	return
}

func (r loginLogRepository) FindOutTimeLog(c context.Context, dayLimit int) (o []model.LoginLog, err error) {
	limitTime := time.Now().Add(time.Duration(-dayLimit*24) * time.Hour)
	err = r.GetDB(c).Where("(state = '0' and login_time < ?) or (state = '1' and logout_time < ?) or (state is null and logout_time < ?)", limitTime, limitTime, limitTime).Find(&o).Error
	return
}

func (r loginLogRepository) Create(c context.Context, o *model.LoginLog) (err error) {
	if err := r.GetDB(c).Create(o).Error; err != nil {
		return err
	}
	AuditOutboxRepository.Add(c, AuditLogin, o.ID, o.LoginTime, map[string]interface{}{"username": o.Username, "clientIp": o.ClientIP,
		"userAgent": o.ClientUserAgent, "success": o.State == "1", "reason": o.Reason})
	return nil
}

func (r loginLogRepository) DeleteByIdIn(c context.Context, ids []string) (err error) {
	return r.GetDB(c).Where("id in ?", ids).Delete(&model.LoginLog{}).Error
}

func (r loginLogRepository) DeleteById(c context.Context, id string) (err error) {
	return r.GetDB(c).Where("id = ?", id).Delete(&model.LoginLog{}).Error
}

func (r loginLogRepository) FindById(c context.Context, id string) (o model.LoginLog, err error) {
	err = r.GetDB(c).Where("id = ?", id).First(&o).Error
	return
}

func (r loginLogRepository) Update(c context.Context, o *model.LoginLog) error {
	return r.GetDB(c).Updates(o).Error
}

func (r loginLogRepository) CountByState(c context.Context, state string) (total int64, err error) {
	err = r.GetDB(c).Where("state = ?", state).Find(&model.LoginLog{}).Count(&total).Error
	return
}

func (r loginLogRepository) CountWithGroupByLoginTime(c context.Context, loginTime time.Time) (counter []dto.DateCounter, err error) {
	day := localDate("login_time")
	err = r.GetDB(c).Table("login_logs").Select(day+" as date, count(id) as value").Where("login_time >= ?", loginTime).Group(day).Scan(&counter).Error
	return
}

func (r loginLogRepository) CountWithGroupByLoginTimeAndUsername(c context.Context, loginTime time.Time) (counter []dto.DateCounter, err error) {
	// 按天统计登录成功的去重用户数（原来同时按用户名分组，每行都是 1；且把登录失败的用户名也算进去）
	day := localDate("login_time")
	err = r.GetDB(c).Table("login_logs").Select(day+" as date, count(distinct username) as value").Where("login_time >= ? and state = ?", loginTime, "1").Group(day).Scan(&counter).Error
	return
}

// ExistSuccessSince 该用户名是否在 since 之后从该 IP 成功登录过
func (r loginLogRepository) ExistSuccessSince(c context.Context, username, clientIp string, since time.Time) (bool, error) {
	var count int64
	err := r.GetDB(c).Model(&model.LoginLog{}).
		Where("username = ? and client_ip = ? and state = ? and login_time > ?", username, clientIp, "1", since).
		Count(&count).Error
	return count > 0, err
}

// RenameAlive 尚未退出的成功登录记录改用新用户名（退出时按用户名更新在线状态）；已结束的记录保留原用户名
func (r loginLogRepository) RenameAlive(c context.Context, oldName, newName string) error {
	return r.GetDB(c).Model(&model.LoginLog{}).Where("state = '1' and logout_time is null and username = ?", oldName).
		Update("username", newName).Error
}
