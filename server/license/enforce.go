// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package license

import (
	"context"
	"fmt"
	"sync"

	"next-terminal/server/repository"
)

var featureNames = map[string]string{
	FeatureSSO:           "单点登录",
	FeatureTickets:       "工单审批",
	FeatureCommandReview: "命令复核",
}

// Require 未开通某项增强能力时返回给用户看的错误；已开通返回 nil
func Require(feature string) error {
	s := Current()
	if s.Has(feature) {
		return nil
	}
	if feature == FeatureMultiOrg {
		return fmt.Errorf("「%s」需要企业版授权，%s", featureNames[feature], stateHint(s))
	}
	return fmt.Errorf("「%s」需要专业版授权，%s", featureNames[feature], stateHint(s))
}

func stateHint(s Status) string {
	switch s.State {
	case StateActive:
		return "当前授权未包含该功能"
	case StateExpired:
		return "当前授权已过期"
	case StateRevoked:
		return "当前授权已被吊销"
	case StateInvalid:
		return "当前授权未生效：" + s.Message
	default:
		if s.Edition == EditionCommunity {
			return "当前为社区版"
		}
		return "当前为免费版"
	}
}

var quotaMu sync.Mutex

// LockQuota 串行化“检查额度 + 写入”。CheckUserQuota 是先计数再插入，
// 并发创建会一起通过检查而超出上限，所以调用方必须在检查与插入（或启用用户）期间一直持有这把锁：
//
//	unlock := license.LockQuota()
//	defer unlock()
//	if err := license.CheckUserQuota(c); err != nil { return err }
//	// ...插入...
//
// 返回的 unlock 可以重复调用。单进程内有效；多实例部署需另行在数据库层面约束。
func LockQuota() func() {
	quotaMu.Lock()
	return sync.OnceFunc(quotaMu.Unlock)
}

// CheckUserQuota 新增或启用一个用户前检查授权的用户上限（只算启用状态的用户；令牌不带 max_users 时不限）
func CheckUserQuota(c context.Context) error {
	s := Current()
	if s.MaxUsers == Unlimited {
		return nil
	}
	n, err := repository.UserRepository.CountEnabled(c)
	if err != nil {
		return err
	}
	if int(n) >= s.MaxUsers {
		return fmt.Errorf("启用的用户数已达授权上限（%d 个），请先停用不用的账号或增购用户数", s.MaxUsers)
	}
	return nil
}
