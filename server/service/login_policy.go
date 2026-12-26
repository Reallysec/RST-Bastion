// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"

	"next-terminal/server/global/security"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

var LoginPolicyService = new(loginPolicyService)

type loginPolicyService struct {
	baseService
}

func (s loginPolicyService) Create(c context.Context, m *model.LoginPolicy) error {
	return s.Transaction(c, func(ctx context.Context) error {
		if err := repository.LoginPolicyRepository.Create(ctx, m); err != nil {
			return err
		}

		if len(m.TimePeriod) > 0 {
			for i := range m.TimePeriod {
				m.TimePeriod[i].ID = utils.UUID()
				m.TimePeriod[i].LoginPolicyId = m.ID
			}
			if err := repository.TimePeriodRepository.CreateInBatches(ctx, m.TimePeriod); err != nil {
				return err
			}
		}

		return nil
	})
}

func (s loginPolicyService) DeleteByIds(ctx context.Context, ids []string) error {
	return s.Transaction(ctx, func(ctx context.Context) error {
		for _, id := range ids {
			if err := repository.LoginPolicyRepository.DeleteById(ctx, id); err != nil {
				return err
			}
			if err := repository.LoginPolicyUserRefRepository.DeleteByLoginPolicyId(ctx, id); err != nil {
				return err
			}
			if err := repository.TimePeriodRepository.DeleteByLoginPolicyId(ctx, id); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s loginPolicyService) UpdateById(ctx context.Context, m *model.LoginPolicy, id string) error {
	return s.Transaction(ctx, func(ctx context.Context) error {
		if err := repository.LoginPolicyRepository.UpdateById(ctx, m, id); err != nil {
			return err
		}
		if err := repository.TimePeriodRepository.DeleteByLoginPolicyId(ctx, id); err != nil {
			return err
		}
		if len(m.TimePeriod) > 0 {
			for i := range m.TimePeriod {
				m.TimePeriod[i].ID = utils.UUID()
				m.TimePeriod[i].LoginPolicyId = m.ID
			}
			if err := repository.TimePeriodRepository.CreateInBatches(ctx, m.TimePeriod); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s loginPolicyService) FindById(ctx context.Context, id string) (*model.LoginPolicy, error) {
	policy, err := repository.LoginPolicyRepository.FindById(ctx, id)
	if err != nil {
		return nil, err
	}
	timePeriods, err := repository.TimePeriodRepository.FindByLoginPolicyId(ctx, id)
	if err != nil {
		return nil, err
	}
	policy.TimePeriod = timePeriods

	return &policy, nil
}

func (s loginPolicyService) Check(userId, clientIp string) error {
	ctx := context.Background()
	// 按照优先级倒排进行查询
	policies, err := repository.LoginPolicyRepository.FindByUserId(ctx, userId)
	if err != nil {
		return err
	}
	if len(policies) == 0 {
		return nil
	}

	if err := s.checkClientIp(policies, clientIp); err != nil {
		return err
	}

	if err := s.checkWeekDay(policies); err != nil {
		return err
	}
	return nil
}

func (s loginPolicyService) checkClientIp(policies []model.LoginPolicy, clientIp string) error {
	var pass = true
	// 优先级低的先进行判断
	for _, policy := range policies {
		if !policy.Enabled || policy.Rule == LoginRuleReview {
			continue
		}
		if policyMatchesIP(policy.IpGroup, clientIp) {
			pass = policy.Rule == "allow"
		}
	}

	if !pass {
		return errors.New("非常抱歉，您当前使用的IP地址不允许进行登录。")
	}
	return nil
}

func (s loginPolicyService) checkWeekDay(policies []model.LoginPolicy) error {
	// 获取当前日期是星期几
	now := time.Now()
	weekday := int(now.Weekday())
	hwc := now.Format("15:04")

	var timePass = true

	// 优先级低的先进行判断
	for _, policy := range policies {
		if !policy.Enabled || policy.Rule == LoginRuleReview {
			continue
		}
		timePeriods, err := repository.TimePeriodRepository.FindByLoginPolicyId(context.Background(), policy.ID)
		if err != nil {
			return err
		}

		for _, period := range timePeriods {
			if weekday != period.Key {
				continue
			}
			if period.Value == "" {
				continue
			}
			// 只处理对应天的数据
			times := strings.Split(period.Value, "、")
			for _, t := range times {
				if inTimeRange(t, hwc) {
					timePass = policy.Rule == "allow"
				}
			}
		}
	}

	if !timePass {
		return errors.New("非常抱歉，当前时段不允许您进行登录。")
	}

	return nil
}

func (s loginPolicyService) Bind(ctx context.Context, loginPolicyId string, items []model.LoginPolicyUserRef) error {
	return s.Transaction(ctx, func(ctx context.Context) error {
		var results []model.LoginPolicyUserRef
		for i := range items {
			if items[i].UserId == "" {
				continue
			}
			exist, err := repository.UserRepository.ExistById(ctx, items[i].UserId)
			if err != nil {
				continue
			}
			if !exist {
				continue
			}
			refId := utils.Sign([]string{items[i].UserId, loginPolicyId})
			if err := repository.LoginPolicyUserRefRepository.DeleteId(ctx, refId); err != nil {
				return err
			}
			results = append(results, model.LoginPolicyUserRef{
				ID:            refId,
				UserId:        items[i].UserId,
				LoginPolicyId: loginPolicyId,
			})
		}
		if len(results) == 0 {
			return nil
		}

		return repository.LoginPolicyUserRefRepository.CreateInBatches(ctx, results)
	})
}

func (s loginPolicyService) Unbind(ctx context.Context, loginPolicyId string, items []model.LoginPolicyUserRef) error {
	return s.Transaction(ctx, func(ctx context.Context) error {
		for i := range items {
			if items[i].UserId == "" {
				continue
			}
			if err := repository.LoginPolicyUserRefRepository.DeleteByLoginPolicyIdAndUserId(ctx, loginPolicyId, items[i].UserId); err != nil {
				return err
			}
		}
		return nil
	})
}

// policyMatchesIP IP 组为逗号分隔的 IP、CIDR、范围（支持 IPv6），0.0.0.0 表示所有地址。
// 原实现不去除逗号后的空格、不支持 IPv6，“0.0.0.0 匹配所有”的约定也没有实现。
func policyMatchesIP(ipGroup, clientIp string) bool {
	addr, err := netip.ParseAddr(clientIp)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, item := range strings.Split(ipGroup, ",") {
		if strings.TrimSpace(item) == "0.0.0.0" {
			return true
		}
	}
	return security.MatchIP(ipGroup, addr)
}

// inTimeRange 判断 "HH:MM~HH:MM" 半开区间是否包含 hhmm；结束时间 00:00 表示当天 24:00。
// 原实现结束时间为 00:00 的时段（如 23:30~00:00）永远不命中。
func inTimeRange(r, hhmm string) bool {
	parts := strings.Split(r, "~")
	if len(parts) != 2 {
		return false
	}
	start, end := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
	if end == "00:00" {
		end = "24:00"
	}
	return start <= hhmm && hhmm < end
}

// LoginRuleReview 登录策略的“需要审批”规则：命中时登录要等审批人通过（由企业版实现，见 SetLoginReviewApplies）。
// 不参与允许、拒绝的判断：先按其他策略决定能否登录，能登录时再看是否需要审批
const LoginRuleReview = "review"

// NeedsReview 用户这次登录是否需要审批：启用的审批策略中，IP 组匹配，且未设置时段或当前在设置的时段内
func (s loginPolicyService) NeedsReview(userId, clientIp string) (bool, error) {
	policies, err := repository.LoginPolicyRepository.FindByUserId(context.Background(), userId)
	if err != nil {
		return false, err
	}
	now := time.Now()
	weekday := int(now.Weekday())
	hwc := now.Format("15:04")
	for _, policy := range policies {
		if !policy.Enabled || policy.Rule != LoginRuleReview || !policyMatchesIP(policy.IpGroup, clientIp) {
			continue
		}
		periods, err := repository.TimePeriodRepository.FindByLoginPolicyId(context.Background(), policy.ID)
		if err != nil {
			return false, err
		}
		limited, inPeriod := false, false
		for _, period := range periods {
			if period.Value == "" {
				continue
			}
			limited = true
			if period.Key != weekday {
				continue
			}
			for _, t := range strings.Split(period.Value, "、") {
				if inTimeRange(t, hwc) {
					inPeriod = true
				}
			}
		}
		if !limited || inPeriod {
			return true, nil
		}
	}
	return false, nil
}

// loginReviewApplies 登录审批是否对用户生效，由企业版登记。没有登记时不要求审批：没有人能处理审批，要求审批等于锁住账号
var loginReviewApplies = func(*model.User) bool { return false }

// SetLoginReviewApplies 登记登录审批的判断，只能在 init 阶段调用
func SetLoginReviewApplies(f func(user *model.User) bool) { loginReviewApplies = f }

// WarnLoginReviewSkipped 登录命中“需要审批”的策略，但这个版本没有登录审批：照常登录并写日志，提醒管理员改用其他策略
func WarnLoginReviewSkipped(user *model.User, clientIp string) {
	if user.ID == SuperAdminID {
		return
	}
	if need, err := LoginPolicyService.NeedsReview(user.ID, clientIp); err == nil && need {
		log.Warn("登录策略要求审批，但当前版本没有工单审批，按不需要审批处理", log.String("user", user.Username))
	}
}

// LoginReviewRequired 用户这次登录（或使用长期令牌）是否要经过登录审批：命中“需要审批”的策略且登录审批对其生效。
// 查询出错时按需要审批处理
func LoginReviewRequired(user *model.User, clientIp string) bool {
	if !loginReviewApplies(user) {
		return false
	}
	need, err := LoginPolicyService.NeedsReview(user.ID, clientIp)
	return err != nil || need
}
