// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package repository

import (
	"context"
	"strconv"
	"strings"

	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/model"

	"gorm.io/gorm"
)

var UserRepository = new(userRepository)

type userRepository struct {
	baseRepository
}

func (r userRepository) FindAll(c context.Context) (o []model.User, err error) {
	err = r.GetDB(c).Find(&o).Error
	return
}

func (r userRepository) Find(c context.Context, pageIndex, pageSize int, username, nickname, mail, online, loginPolicyId, order, field string) (o []model.UserForPage, total int64, err error) {
	db := r.GetDB(c).Table("users").Select("users.id,users.username,users.nickname,users.mail,users.online,users.created,users.type,users.status,users.source, users.totp_secret, users.phone")
	dbCounter := r.GetDB(c).Table("users")
	// 组织内只列出本组织成员；全部组织视图列出所有用户（docs/MULTI_ORG.md）
	if org := orgctx.OrgID(c); org != "" {
		member := "users.id in (select user_id from org_members where org_id = ?)"
		db = db.Where(member, org)
		dbCounter = dbCounter.Where(member, org)
	}

	if loginPolicyId != "" {
		db = db.Joins("left join login_policies_ref as ref on users.id = ref.user_id")
		dbCounter = dbCounter.Joins("left join login_policies_ref as ref on users.id = ref.user_id")

		db = db.Where("ref.login_policy_id = ?", loginPolicyId)
		dbCounter = dbCounter.Where("ref.login_policy_id = ?", loginPolicyId)
	}

	if len(username) > 0 {
		db = db.Where("users.username like ?", "%"+username+"%")
		dbCounter = dbCounter.Where("username like ?", "%"+username+"%")
	}

	if len(nickname) > 0 {
		db = db.Where("users.nickname like ?", "%"+nickname+"%")
		dbCounter = dbCounter.Where("nickname like ?", "%"+nickname+"%")
	}

	if len(mail) > 0 {
		db = db.Where("users.mail like ?", "%"+mail+"%")
		dbCounter = dbCounter.Where("mail like ?", "%"+mail+"%")
	}

	if online != "" {
		_online, err := strconv.ParseBool(online)
		if err != nil {
			return nil, 0, err
		}
		db = db.Where("users.online = ?", _online)
		dbCounter = dbCounter.Where("users.online = ?", _online)
	}

	err = dbCounter.Count(&total).Error
	if err != nil {
		return nil, 0, err
	}

	if order == "ascend" {
		order = "asc"
	} else {
		order = "desc"
	}

	if field == "username" {
		field = "username"
	} else if field == "nickname" {
		field = "nickname"
	} else {
		field = "created"
	}

	err = db.Order("users." + field + " " + order).Offset((pageIndex - 1) * pageSize).Limit(pageSize).Find(&o).Error
	if o == nil {
		o = make([]model.UserForPage, 0)
	}

	for i := 0; i < len(o); i++ {
		if o[i].TOTPSecret == "" || o[i].TOTPSecret == "-" {
			o[i].TOTPSecret = "0"
		} else {
			o[i].TOTPSecret = "1"
		}
	}
	return
}

// FindById 只认与数据库里完全相同的 ID：MySQL 默认的排序规则不区分大小写，而权限判断（超级管理员、是不是本人）
// 按原样比较提交的 ID，换成大写就能绕过
func (r userRepository) FindById(c context.Context, id string) (o model.User, err error) {
	err = r.GetDB(c).Where("id = ?", id).First(&o).Error
	if err == nil && o.ID != id {
		return model.User{}, gorm.ErrRecordNotFound
	}
	return
}

// FindByUsername 按登录名查找。MySQL 默认的排序规则还忽略重音、全角和零宽字符，登录锁定却按输入的名称计数，
// 换一种写法就能多试几次密码，所以只接受大小写的差别；多个账号只差大小写时取完全相同的那个
func (r userRepository) FindByUsername(c context.Context, username string) (o model.User, err error) {
	var users []model.User
	if err = r.GetDB(c).Where("username = ?", username).Order("id").Find(&users).Error; err != nil {
		return o, err
	}
	err = gorm.ErrRecordNotFound
	for _, u := range users {
		if u.Username == username {
			return u, nil
		}
		if err != nil && strings.ToLower(u.Username) == strings.ToLower(username) {
			o, err = u, nil
		}
	}
	return o, err
}

func (r userRepository) ExistByUsername(c context.Context, username string) (exist bool, err error) {
	user := model.User{}
	var count uint64
	err = r.GetDB(c).Table(user.TableName()).Select("count(*)").
		Where("username = ?", username).
		Find(&count).
		Error
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (r userRepository) ExistById(c context.Context, id string) (exist bool, err error) {
	user := model.User{}
	var count uint64
	err = r.GetDB(c).Table(user.TableName()).Select("count(*)").
		Where("id = ?", id).
		Find(&count).
		Error
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (r userRepository) FindOnlineUsers(c context.Context) (o []model.User, err error) {
	err = r.GetDB(c).Where("online = ?", true).Find(&o).Error
	return
}

func (r userRepository) Create(c context.Context, o *model.User) error {
	return r.GetDB(c).Create(o).Error
}

func (r userRepository) Update(c context.Context, o *model.User) error {
	return r.GetDB(c).Updates(o).Error
}

func (r userRepository) UpdateOnlineByUsername(c context.Context, username string, online bool) error {
	sql := "update users set online = ? where username = ?"
	return r.GetDB(c).Exec(sql, online, username).Error
}

func (r userRepository) DeleteById(c context.Context, id string) error {
	return r.GetDB(c).Where("id = ?", id).Delete(&model.User{}).Error
}

func (r userRepository) FindBySource(c context.Context, source string) (o []model.User, err error) {
	err = r.GetDB(c).Where("source = ?", source).Find(&o).Error
	return
}

func (r userRepository) CountOnlineUser(c context.Context) (total int64, err error) {
	err = r.inOrg(c, r.GetDB(c).Model(&model.User{})).Where("online = ?", true).Count(&total).Error
	return
}

func (r userRepository) Count(c context.Context) (total int64, err error) {
	err = r.inOrg(c, r.GetDB(c).Model(&model.User{})).Count(&total).Error
	return
}

func (r userRepository) CountEnabled(c context.Context) (total int64, err error) {
	err = r.GetDB(c).Model(&model.User{}).Where("status = ?", nt.StatusEnabled).Count(&total).Error
	return
}

// UpdatePassword 写入新密码摘要、改密时间与是否需要再次改密（显式列名：Updates 会跳过 false）
func (r userRepository) UpdatePassword(c context.Context, id, hash string, changedAt int64, mustChange bool) error {
	return r.GetDB(c).Model(&model.User{}).Where("id = ?", id).Updates(map[string]interface{}{
		"password":             hash,
		"password_changed_at":  changedAt,
		"must_change_password": mustChange,
	}).Error
}

// FindByExternal 按外部身份查找账号
func (r userRepository) FindByExternal(c context.Context, source, issuer, id string) (o model.User, err error) {
	err = r.GetDB(c).Where("source = ? AND external_issuer = ? AND "+ExactMatch("external_id"), source, issuer, id).First(&o).Error
	return
}

// FindByUsernameFold 用户名忽略大小写查找（调用方先做 NFKC 规范化）；SQLite 的 lower() 只处理 ASCII
func (r userRepository) FindByUsernameFold(c context.Context, username string) (o []model.User, err error) {
	err = r.GetDB(c).Where("lower(username) = lower(?)", username).Find(&o).Error
	return
}

// UpdateExternal 补写外部身份
func (r userRepository) UpdateExternal(c context.Context, id, issuer, externalID string) error {
	return r.GetDB(c).Model(&model.User{}).Where("id = ?", id).
		Updates(map[string]interface{}{"external_issuer": issuer, "external_id": externalID}).Error
}

// UpdateProfile 同步昵称与邮箱（空值也写入，目录里清空的邮箱能同步过来）
func (r userRepository) UpdateProfile(c context.Context, id, nickname, mail string) error {
	return r.GetDB(c).Model(&model.User{}).Where("id = ?", id).
		Updates(map[string]interface{}{"nickname": nickname, "mail": mail}).Error
}

// UpdateUsername 修改用户名（外部账号跟随目录或 IdP 改名）
func (r userRepository) UpdateUsername(c context.Context, id, username string) error {
	return r.GetDB(c).Model(&model.User{}).Where("id = ?", id).Update("username", username).Error
}

// UpdatePhone 修改手机号（空值清除）
func (r userRepository) UpdatePhone(c context.Context, id, phone string) error {
	return r.GetDB(c).Model(&model.User{}).Where("id = ?", id).Update("phone", phone).Error
}

// UpdateFields 按列更新（多组织：默认组织、类型）
func (r userRepository) UpdateFields(c context.Context, id string, fields map[string]interface{}) error {
	return r.GetDB(c).Model(&model.User{}).Where("id = ?", id).Updates(fields).Error
}

// ClearDefaultOrg 组织删除后，以它为默认组织的用户改回默认组织
func (r userRepository) ClearDefaultOrg(c context.Context, orgId string) error {
	return r.GetDB(c).Model(&model.User{}).Where("default_org_id = ?", orgId).Update("default_org_id", "default").Error
}

// inOrg 当前上下文是具体组织时只统计该组织的成员（概览计数）；用户表本身是全局表
func (r userRepository) inOrg(c context.Context, db *gorm.DB) *gorm.DB {
	if org := orgctx.OrgID(c); org != "" {
		return db.Where("users.id in (select user_id from org_members where org_id = ?)", org)
	}
	return db
}
