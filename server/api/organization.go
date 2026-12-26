// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package api

import (
	"next-terminal/server/common/maps"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/service"

	"github.com/labstack/echo/v4"
)

// MyOrgsEndpoint 当前用户可切换的组织与当前组织
func (api AccountApi) MyOrgsEndpoint(c echo.Context) error {
	account, _ := GetCurrentAccount(c)
	orgs, err := service.OrgService.OrgsFor(account)
	if err != nil {
		return err
	}
	current := orgctx.OrgID(Ctx(c))
	if orgctx.IsAll(Ctx(c)) {
		current = orgctx.AllOrgs
	}
	return Success(c, maps.Map{
		"enabled":    service.MultiOrgEnabled(),
		"current":    current,
		"defaultOrg": service.OrgService.DefaultOrgOf(account),
		"canViewAll": service.MultiOrgEnabled() && service.OrgService.CanViewAll(account.ID),
		"system":     service.OrgService.HasSystemRole(account.ID),
		"items":      orgs,
	})
}
