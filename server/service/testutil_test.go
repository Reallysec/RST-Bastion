// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"
	"next-terminal/server/common"
	"next-terminal/server/common/nt"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
	"testing"
)

// stubReviewer 社区版测试里代替命令复核的实现：只让 CommandReviewAvailable 成立，不会通过任何命令
type stubReviewer struct{}

func (stubReviewer) ReviewCommand(context.Context, string, string, string, string, string, string, func(string)) string {
	return ""
}
func (stubReviewer) Withdraw(string)                {}
func (stubReviewer) MarkNotExecuted(string, string) {}
func (stubReviewer) AlertReceivers(context.Context, string, string) ([]string, error) {
	return nil, nil
}

// withTicketLicense 替换企业功能的授权检查；社区版没有命令复核的实现时换成 stubReviewer
func withTicketLicense(t *testing.T, ok bool) {
	t.Helper()
	old, oldReviewer := requireFeature, commandReviewer
	if commandReviewer == nil {
		commandReviewer = stubReviewer{}
	}
	requireFeature = func(string) error {
		if ok {
			return nil
		}
		return errors.New("需要专业版授权")
	}
	t.Cleanup(func() { requireFeature, commandReviewer = old, oldReviewer })
}

func testUser(t *testing.T, name string) *model.User {
	t.Helper()
	u := &model.User{ID: utils.UUID(), Username: name + "-" + utils.UUID()[:8], Nickname: name, Type: nt.TypeUser, Status: nt.StatusEnabled, Created: common.NowJsonTime()}
	if err := repository.UserRepository.Create(tctx, u); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.UserRepository.DeleteById(tctx, u.ID) })
	return u
}

func testAsset(t *testing.T, name string) *model.Asset {
	t.Helper()
	a := &model.Asset{ID: utils.UUID(), Name: name + "-" + utils.UUID()[:8], Protocol: "ssh", IP: "10.9.9.9", Port: 22, AccountType: "custom", Created: common.NowJsonTime()}
	if err := repository.AssetRepository.Create(tctx, a); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = AssetService.DeleteById(tctx, a.ID) })
	return a
}
