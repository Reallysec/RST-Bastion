// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

//go:build !ee

package service

import (
	"testing"

	"next-terminal/server/model"
	"next-terminal/server/utils"
)

// 社区版没有登录审批：从企业版带来的“需要审批”策略不会锁住账号，允许、拒绝的策略照常生效
func TestCommunityIgnoresLoginReviewPolicy(t *testing.T) {
	withTicketLicense(t, true)
	u := testUser(t, "ce-review")
	for _, p := range []model.LoginPolicy{
		{Name: "review", IpGroup: "10.31.0.0/16", Priority: 1, Rule: LoginRuleReview},
		{Name: "reject", IpGroup: "10.31.9.0/24", Priority: 2, Rule: "reject"},
	} {
		p.ID, p.Enabled = utils.UUID(), true
		if err := LoginPolicyService.Create(tctx, &p); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = LoginPolicyService.DeleteByIds(tctx, []string{p.ID}) })
		if err := LoginPolicyService.Bind(tctx, p.ID, []model.LoginPolicyUserRef{{UserId: u.ID}}); err != nil {
			t.Fatal(err)
		}
	}
	if need, err := LoginPolicyService.NeedsReview(u.ID, "10.31.1.1"); err != nil || !need {
		t.Fatalf("policy not matched: %v %v", need, err)
	}
	if LoginReviewRequired(u, "10.31.1.1") {
		t.Fatal("login review required without an implementation")
	}
	if err := LoginPolicyService.Check(u.ID, "10.31.1.1"); err != nil {
		t.Fatalf("login denied: %v", err)
	}
	if err := LoginPolicyService.Check(u.ID, "10.31.9.1"); err == nil {
		t.Fatal("reject policy not enforced")
	}
}
