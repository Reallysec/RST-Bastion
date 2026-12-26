// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

//go:build !ee

package service

import (
	"testing"

	"next-terminal/server/common/orgctx"
	"next-terminal/server/model"
)

// 社区版固定使用默认组织：从企业版换过来、库里还有其他组织时，请求头和用户的默认组织设置都不生效
func TestCommunityUsesDefaultOrgOnly(t *testing.T) {
	ensureDefaultOrg(t)
	orgA := testOrg(t, "ce")
	u := testUser(t, "ce")
	joinOrg(t, orgA, u.ID)
	u.DefaultOrgId = orgA
	for _, user := range []*model.User{u, {ID: SuperAdminID}} {
		for _, requested := range []string{"", orgA, orgctx.AllOrgs} {
			org, all, err := OrgService.Resolve(user, requested, "GET")
			if err != nil || all || org != orgctx.DefaultOrgID {
				t.Fatalf("resolve %q: %q %v %v", requested, org, all, err)
			}
		}
		if OrgService.CanEnter(orgA, user.ID) || OrgService.CanActIn(orgA, user.ID) {
			t.Fatal("community user can enter another org")
		}
	}
	orgs, err := OrgService.OrgsFor(u)
	if err != nil || len(orgs) != 1 || orgs[0].ID != orgctx.DefaultOrgID {
		t.Fatalf("orgs: %+v %v", orgs, err)
	}
}
