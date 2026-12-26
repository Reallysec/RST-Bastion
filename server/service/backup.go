// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"next-terminal/server/common"
	"next-terminal/server/common/maps"
	"next-terminal/server/common/nt"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/config"
	"next-terminal/server/dto"
	"next-terminal/server/env"
	"next-terminal/server/global/security"
	"next-terminal/server/license"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"

	"gorm.io/gorm"
)

var BackupService = new(backupService)

type backupService struct {
	baseService
}

// Export 导出全部组织的数据（备份属于系统级菜单）：组织、成员，各隔离表的行带 org_id（docs/MULTI_ORG.md 第 5 节）
func (service backupService) Export(ctx context.Context) (error, *dto.Backup) {
	ctx = orgctx.System(ctx)
	users, err := repository.UserRepository.FindAll(ctx)
	if err != nil {
		return err, nil
	}
	organizations, err := repository.OrganizationRepository.FindAll(ctx)
	if err != nil {
		return err, nil
	}
	var orgMembers []model.OrgMember
	if err := repository.OrgMemberRepository.GetDB(ctx).Find(&orgMembers).Error; err != nil {
		return err, nil
	}
	for i := range users {
		users[i].Password = ""
	}
	userGroups, err := repository.UserGroupRepository.FindAll(ctx)
	if err != nil {
		return err, nil
	}
	if len(userGroups) > 0 {
		for i := range userGroups {
			members, err := repository.UserGroupMemberRepository.FindUserIdsByUserGroupId(ctx, userGroups[i].ID)
			if err != nil {
				return err, nil
			}
			userGroups[i].Members = members
		}
	}

	storages, err := repository.StorageRepository.FindAll(ctx)
	if err != nil {
		return err, nil
	}

	strategies, err := repository.StrategyRepository.FindAll(ctx)
	if err != nil {
		return err, nil
	}
	jobs, err := repository.JobRepository.FindAll(ctx)
	if err != nil {
		return err, nil
	}
	accessSecurities, err := repository.SecurityRepository.FindAll(ctx)
	if err != nil {
		return err, nil
	}
	accessGateways, err := repository.GatewayRepository.FindAll(ctx)
	if err != nil {
		return err, nil
	}
	// 与凭证一致，备份中为明文（导入到其他实例时用对方的密钥重新加密）
	for i := range accessGateways {
		if err := GatewayService.Decrypt(&accessGateways[i], config.GlobalCfg.EncryptionPassword); err != nil {
			return err, nil
		}
	}
	commands, err := repository.CommandRepository.FindAll(ctx)
	if err != nil {
		return err, nil
	}
	credentials, err := repository.CredentialRepository.FindAll(ctx)
	if err != nil {
		return err, nil
	}
	if len(credentials) > 0 {
		for i := range credentials {
			if err := CredentialService.Decrypt(&credentials[i], config.GlobalCfg.EncryptionPassword); err != nil {
				return err, nil
			}
		}
	}
	assets, err := repository.AssetRepository.FindAll(ctx)
	if err != nil {
		return err, nil
	}
	var assetMaps = make([]map[string]interface{}, 0)
	if len(assets) > 0 {
		for i := range assets {
			asset := assets[i]
			if err := AssetService.Decrypt(&asset, config.GlobalCfg.EncryptionPassword); err != nil {
				return err, nil
			}
			attributeMap, err := repository.AssetRepository.FindAssetAttrMapByAssetId(ctx, asset.ID)
			if err != nil {
				return err, nil
			}
			itemMap := utils.StructToMap(asset)
			for key := range attributeMap {
				itemMap[key] = attributeMap[key]
			}
			itemMap["created"] = asset.Created.Format("2006-01-02 15:04:05")
			assetMaps = append(assetMaps, itemMap)
		}
	}

	authorised, err := repository.AuthorisedRepository.FindAll(ctx, "", "", "")
	if err != nil {
		return err, nil
	}
	commandFilters, err := repository.CommandFilterRepository.FindAll(ctx)
	if err != nil {
		return err, nil
	}
	var commandFilterRules []model.CommandFilterRule
	if err := env.GetDB().Find(&commandFilterRules).Error; err != nil {
		return err, nil
	}
	// 子表只导出父对象存在的行
	filterIds := map[string]bool{}
	for _, f := range commandFilters {
		filterIds[f.ID] = true
	}
	commandFilterRules = slices.DeleteFunc(commandFilterRules, func(r model.CommandFilterRule) bool { return !filterIds[r.CommandFilterId] })

	assetAccounts, err := repository.AssetAccountRepository.FindAll(ctx)
	if err != nil {
		return err, nil
	}
	for i := range assetAccounts {
		if err := AssetAccountService.Decrypt(&assetAccounts[i], config.GlobalCfg.EncryptionPassword); err != nil {
			return err, nil
		}
	}

	assetNodes, err := repository.AssetNodeRepository.FindAll(ctx)
	if err != nil {
		return err, nil
	}
	assetNodeRefs, err := repository.AssetNodeRepository.FindAllRefs(ctx)
	if err != nil {
		return err, nil
	}
	nodeIds := map[string]bool{}
	for _, n := range assetNodes {
		nodeIds[n.ID] = true
	}
	assetNodeRefs = slices.DeleteFunc(assetNodeRefs, func(r model.AssetNodeRef) bool { return !nodeIds[r.NodeId] })

	// 账号模板（解密后导出）与应用范围
	accountTemplates, err := repository.AccountTemplateRepository.FindAll(ctx)
	if err != nil {
		return err, nil
	}
	for i := range accountTemplates {
		if err := AccountTemplateService.Decrypt(&accountTemplates[i], config.GlobalCfg.EncryptionPassword); err != nil {
			return err, nil
		}
	}
	accountTemplateTargets, err := repository.AccountTemplateRepository.FindAllTargets(ctx)
	if err != nil {
		return err, nil
	}
	templateIds := map[string]bool{}
	for _, t := range accountTemplates {
		templateIds[t.ID] = true
	}
	accountTemplateTargets = slices.DeleteFunc(accountTemplateTargets, func(t model.AccountTemplateTarget) bool { return !templateIds[t.TemplateId] })

	// 录像对象存储配置（密钥为明文，整个备份文件加密）
	objectStorage, err := RecordingStorageService.BackupConfig()
	if err != nil {
		return err, nil
	}

	backup := dto.Backup{
		AssetNodes:         assetNodes,
		AssetNodeRefs:      assetNodeRefs,
		AssetAccounts:      assetAccounts,
		Authorised:         authorised,
		CommandFilters:     commandFilters,
		CommandFilterRules: commandFilterRules,
		Users:              users,
		UserGroups:         userGroups,
		Storages:           storages,
		Strategies:         strategies,
		Jobs:               jobs,
		AccessSecurities:   accessSecurities,
		AccessGateways:     accessGateways,
		Commands:           commands,
		Credentials:        credentials,
		Assets:             assetMaps,

		// 账号自动化
		AccountTemplates:       accountTemplates,
		AccountTemplateTargets: accountTemplateTargets,

		// 录像对象存储
		ObjectStorage: objectStorage,

		// 多组织
		Organizations: organizations,
		OrgMembers:    orgMembers,
	}
	return nil, &backup
}

// backupString 读取资产 map 中的字符串字段；旧版本备份可能缺少字段，直接类型断言会 panic
func backupString(m maps.Map, key string) string {
	s, _ := m[key].(string)
	return s
}

// Import 恢复备份，返回被跳过、未能恢复的条目说明。
// 资产超出授权上限等错误会回滚整个恢复；访问规则与计划任务在事务提交后才载入内存，回滚时不会残留。
// 每行恢复到它的 org_id 所在组织（备份中的组织先恢复），缺少 org_id 的旧备份数据归入默认组织；
// 未开通多组织时只恢复默认组织的数据，其他组织的行跳过并提示（docs/MULTI_ORG.md 第 5、6 节）
func (service backupService) Import(ctx context.Context, backup *dto.Backup) ([]string, error) {
	sysCtx := orgctx.System(ctx)
	var (
		warnings    []string
		rules       []*security.Security
		runningJobs []model.Job
	)
	var skipped int
	err := env.GetDB().Transaction(func(tx *gorm.DB) error {
		ctx := WithoutTemplateApply(service.TxContext(sysCtx, tx)) // 批量恢复资产时不应用账号模板、不自动推送
		// 可以恢复到的组织：本实例已有的组织，加上备份中的组织（开通多组织时）
		orgs := map[string]bool{orgctx.DefaultOrgID: true}
		if existingOrgs, err := repository.OrganizationRepository.FindAll(ctx); err == nil {
			for _, o := range existingOrgs {
				orgs[o.ID] = true
			}
		} else {
			return err
		}
		multi := MultiOrgEnabled()
		for _, o := range backup.Organizations {
			if o.ID == "" || orgs[o.ID] || !multi {
				continue
			}
			name := strings.TrimSpace(o.Name)
			if dup, _ := repository.OrganizationRepository.ExistsByName(ctx, name, ""); dup || name == "" {
				name = name + "-" + o.ID[:min(8, len(o.ID))]
			}
			if err := repository.OrganizationRepository.Create(ctx, &model.Organization{ID: o.ID, Name: name, Description: o.Description, Created: common.NowJsonTime()}); err != nil {
				return err
			}
			orgs[o.ID] = true
		}
		skippedOrg := 0
		// in 行所属组织的上下文；组织不可用（未开通多组织时的其他组织）时 ok 为 false
		in := func(orgId string) (context.Context, bool) {
			if orgId == "" {
				orgId = orgctx.DefaultOrgID
			}
			if !orgs[orgId] || (!multi && orgId != orgctx.DefaultOrgID) {
				skippedOrg++
				return nil, false
			}
			return orgctx.WithOrg(ctx, orgId), true
		}
		// existing 在 c 所在组织中查找已有的相同记录，重复导入同一份备份时映射到它而不是再建一份
		existing := func(c context.Context, table, query string, args ...interface{}) string {
			var id string
			tx.WithContext(c).Table(table).Select("id").Where(query, args...).Limit(1).Scan(&id)
			if id != "" {
				skipped++
			}
			return id
		}
		// 旧 ID -> 本实例 ID。登录账号已存在的用户映射到现有用户，其名下数据归属现有用户
		var userIdMapping = make(map[string]string)
		var createdUsers = make(map[string]bool)
		for _, item := range backup.Users {
			oldId := item.ID
			existing, err := repository.UserRepository.FindByUsername(ctx, item.Username)
			if err == nil {
				userIdMapping[oldId] = existing.ID
				continue
			}
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
			if err := CheckReservedUsername(item.Username); err != nil {
				warnings = append(warnings, "用户「"+item.Username+"」未恢复："+err.Error())
				continue
			}
			item.ID = utils.UUID()
			item.Password = utils.GenPassword()
			if item.Status != nt.StatusDisabled {
				if err := license.CheckUserQuota(ctx); err != nil {
					item.Status = nt.StatusDisabled
					warnings = append(warnings, "用户「"+item.Username+"」已恢复为停用状态："+err.Error())
				}
			}
			if !orgs[item.DefaultOrgId] {
				item.DefaultOrgId = orgctx.DefaultOrgID
			}
			if err := repository.UserRepository.Create(ctx, &item); err != nil {
				return err
			}
			// 旧版本备份没有成员关系：新建的用户加入默认组织
			if len(backup.OrgMembers) == 0 {
				if err := OrgService.JoinOnCreate(ctx, item.ID, orgctx.DefaultOrgID); err != nil {
					return err
				}
			}
			userIdMapping[oldId] = item.ID
			createdUsers[item.ID] = true
		}

		// 组织成员：用户与组织都已恢复时才恢复（重复加入幂等）
		for _, m := range backup.OrgMembers {
			uid, ok := userIdMapping[m.UserId]
			if !ok || !orgs[m.OrgId] || (!multi && m.OrgId != orgctx.DefaultOrgID) {
				continue
			}
			if err := repository.OrgMemberRepository.Add(ctx, &model.OrgMember{OrgId: m.OrgId, UserId: uid, Created: common.NowJsonTime()}); err != nil {
				return err
			}
		}

		var userGroupIdMapping = make(map[string]string)
		for _, item := range backup.UserGroups {
			ctx, ok := in(item.OrgId)
			if !ok {
				continue
			}
			var members = make([]string, 0)
			for _, member := range item.Members {
				if id, ok := userIdMapping[member]; ok {
					members = append(members, id)
				}
			}
			if id := existing(ctx, "user_groups", "name = ?", item.Name); id != "" {
				// 同名用户组映射到现有组，其授权恢复到现有组上；成员不变
				userGroupIdMapping[item.ID] = id
				continue
			}
			userGroup, err := UserGroupService.Create(ctx, item.Name, members)
			if err != nil {
				return err
			}
			userGroupIdMapping[item.ID] = userGroup.ID
		}

		for _, item := range backup.Storages {
			owner, ok := userIdMapping[item.Owner]
			if item.IsDefault {
				// 默认空间的 ID 与用户 ID 相同（“我的文件”按此查找）；已存在的用户保留自己的默认空间
				if !ok || !createdUsers[owner] {
					continue
				}
				item.ID = owner
			} else {
				if existing(ctx, "storages", "name = ? and owner = ?", item.Name, owner) != "" {
					continue
				}
				item.ID = utils.UUID()
			}
			item.Owner = owner
			item.Created = common.NowJsonTime()
			if err := repository.StorageRepository.Create(ctx, &item); err != nil {
				return err
			}
		}

		var strategyIdMapping = make(map[string]string)
		for _, item := range backup.Strategies {
			ctx, ok := in(item.OrgId)
			if !ok {
				continue
			}
			oldId := item.ID
			if id := existing(ctx, "strategies", "name = ?", item.Name); id != "" {
				strategyIdMapping[oldId] = id
				continue
			}
			item.ID = utils.UUID()
			item.Created = common.NowJsonTime()
			if err := repository.StrategyRepository.Create(ctx, &item); err != nil {
				return err
			}
			strategyIdMapping[oldId] = item.ID
		}

		for _, item := range backup.AccessSecurities {
			if existing(ctx, "access_securities", "ip = ? and rule = ?", item.IP, item.Rule) != "" {
				continue
			}
			item.ID = utils.UUID()
			if err := repository.SecurityRepository.Create(ctx, &item); err != nil {
				return err
			}
			rules = append(rules, &security.Security{ID: item.ID, IP: item.IP, Rule: item.Rule, Priority: item.Priority})
		}

		var accessGatewayIdMapping = make(map[string]string)
		for _, item := range backup.AccessGateways {
			ctx, ok := in(item.OrgId)
			if !ok {
				continue
			}
			oldId := item.ID
			if id := existing(ctx, "access_gateways", "name = ?", item.Name); id != "" {
				accessGatewayIdMapping[oldId] = id
				continue
			}
			item.ID = utils.UUID()
			item.Created = common.NowJsonTime()
			if err := GatewayService.Encrypt(&item, config.GlobalCfg.EncryptionPassword); err != nil {
				return err
			}
			if err := repository.GatewayRepository.Create(ctx, &item); err != nil {
				return err
			}
			accessGatewayIdMapping[oldId] = item.ID
		}

		for _, item := range backup.Commands {
			ctx, ok := in(item.OrgId)
			if !ok {
				continue
			}
			if existing(ctx, "commands", "name = ? and content = ?", item.Name, item.Content) != "" {
				continue
			}
			item.ID = utils.UUID()
			item.Created = common.NowJsonTime()
			if err := repository.CommandRepository.Create(ctx, &item); err != nil {
				return err
			}
		}

		var credentialIdMapping = make(map[string]string)
		for _, item := range backup.Credentials {
			ctx, ok := in(item.OrgId)
			if !ok {
				continue
			}
			oldId := item.ID
			item.Owner = userIdMapping[item.Owner]
			if id := existing(ctx, "credentials", "name = ? and owner = ?", item.Name, item.Owner); id != "" {
				credentialIdMapping[oldId] = id
				continue
			}
			item.ID = utils.UUID()
			if err := CredentialService.Create(ctx, &item); err != nil {
				return err
			}
			credentialIdMapping[oldId] = item.ID
		}

		var assetIdMapping = make(map[string]string)
		restoredAsset := map[string]bool{} // 本次新建的资产（旧 ID）
		for _, raw := range backup.Assets {
			data, err := json.Marshal(raw)
			if err != nil {
				return err
			}
			m := maps.Map{}
			if err := json.Unmarshal(data, &m); err != nil {
				return err
			}
			ctx, ok := in(backupString(m, "orgId"))
			if !ok {
				continue
			}
			delete(m, "orgId")
			if credentialId := backupString(m, "credentialId"); credentialId != "" && credentialId != "-" {
				m["credentialId"] = credentialIdMapping[credentialId]
			}
			if accessGatewayId := backupString(m, "accessGatewayId"); accessGatewayId != "" && accessGatewayId != "-" {
				m["accessGatewayId"] = accessGatewayIdMapping[accessGatewayId]
			}
			oldId := backupString(m, "id")
			m["owner"] = userIdMapping[backupString(m, "owner")]
			if id := existing(ctx, "assets", "name = ? and protocol = ? and ip = ? and port = ?",
				backupString(m, "name"), backupString(m, "protocol"), backupString(m, "ip"), m["port"]); id != "" {
				assetIdMapping[oldId] = id
				continue
			}
			asset, err := AssetService.Create(ctx, m)
			if err != nil {
				return err
			}
			assetIdMapping[oldId] = asset.ID
			restoredAsset[oldId] = true
		}

		// 资产上的其他账号：只恢复到本次新建的资产上（已存在的资产保留现有账号）
		for _, item := range backup.AssetAccounts {
			newAssetId, ok := assetIdMapping[item.AssetId]
			if !ok || !restoredAsset[item.AssetId] {
				continue
			}
			ctx, ok := in(item.OrgId)
			if !ok {
				continue
			}
			if item.AccountType == "credential" {
				if id, ok := credentialIdMapping[item.CredentialId]; ok {
					item.CredentialId = id
				} else {
					warnings = append(warnings, "账号「"+item.Name+"」引用的授权凭证不在备份中，未恢复")
					continue
				}
			}
			item.ID = utils.UUID()
			item.AssetId = newAssetId
			item.Encrypted = false
			if err := AssetAccountService.Encrypt(&item, config.GlobalCfg.EncryptionPassword); err != nil {
				return err
			}
			if err := repository.AssetAccountRepository.Create(ctx, &item); err != nil {
				return err
			}
		}

		// 命令过滤器：同名的映射到现有过滤器（不合并规则）
		var commandFilterIdMapping = make(map[string]string)
		for _, item := range backup.CommandFilters {
			ctx, ok := in(item.OrgId)
			if !ok {
				continue
			}
			oldId := item.ID
			if id := existing(ctx, "command_filters", "name = ?", item.Name); id != "" {
				commandFilterIdMapping[oldId] = id
				continue
			}
			item.ID = utils.UUID()
			if err := repository.CommandFilterRepository.Create(ctx, &item); err != nil {
				return err
			}
			commandFilterIdMapping[oldId] = item.ID
			for _, rule := range backup.CommandFilterRules {
				if rule.CommandFilterId != oldId {
					continue
				}
				if err := CommandFilterService.ValidateRule(&rule); err != nil {
					warnings = append(warnings, "命令过滤器「"+item.Name+"」的规则「"+rule.Command+"」无效，未恢复："+err.Error())
					continue
				}
				rule.ID = utils.UUID()
				rule.CommandFilterId = item.ID
				if err := repository.CommandFilterRepository.CreateRule(ctx, &rule); err != nil {
					return err
				}
			}
		}

		// 资产节点：同一上级下同名的节点视为同一个；按层级逐轮恢复，上级先于子节点
		nodeIdMapping := map[string]string{}
		pending := backup.AssetNodes
		for len(pending) > 0 {
			var next []model.AssetNode
			for _, item := range pending {
				parent := ""
				if item.ParentId != "" {
					p, ok := nodeIdMapping[item.ParentId]
					if !ok {
						next = append(next, item)
						continue
					}
					parent = p
				}
				oldId := item.ID
				ctx, ok := in(item.OrgId)
				if !ok {
					continue
				}
				if id := existing(ctx, "asset_nodes", "parent_id = ? and name = ?", parent, item.Name); id != "" {
					nodeIdMapping[oldId] = id
					continue
				}
				item.ID, item.ParentId, item.Created = utils.UUID(), parent, common.NowJsonTime()
				if err := repository.AssetNodeRepository.Create(ctx, &item); err != nil {
					return err
				}
				nodeIdMapping[oldId] = item.ID
			}
			if len(next) == len(pending) {
				warnings = append(warnings, fmt.Sprintf("%d 个资产节点的上级不在备份中，未恢复", len(next)))
				break
			}
			pending = next
		}
		for _, ref := range backup.AssetNodeRefs {
			assetId, ok1 := assetIdMapping[ref.AssetId]
			nodeId, ok2 := nodeIdMapping[ref.NodeId]
			if !ok1 || !ok2 || existing(ctx, "asset_node_refs", "asset_id = ? and node_id = ?", assetId, nodeId) != "" {
				continue
			}
			if err := repository.AssetNodeRepository.CreateRef(ctx, &model.AssetNodeRef{ID: utils.UUID(), AssetId: assetId, NodeId: nodeId}); err != nil {
				return err
			}
		}

		// 资产授权：资产与用户（组）都已恢复时才恢复；授权策略映射到新策略
		for _, item := range backup.Authorised {
			ctx, ok := in(item.OrgId)
			if !ok {
				continue
			}
			if item.NodeId != "" {
				if item.NodeId, ok = nodeIdMapping[item.NodeId]; !ok {
					continue
				}
				item.AssetId = ""
			} else if item.AssetId, ok = assetIdMapping[item.AssetId]; !ok {
				continue
			}
			if item.UserId != "" {
				if item.UserId, ok = userIdMapping[item.UserId]; !ok {
					continue
				}
			}
			if item.UserGroupId != "" {
				if item.UserGroupId, ok = userGroupIdMapping[item.UserGroupId]; !ok {
					continue
				}
			}
			// 命令过滤器映射不到时保留原 ID：接入时读取失败会拒绝建立会话，而不是放开限制
			if id, found := commandFilterIdMapping[item.CommandFilterId]; found {
				item.CommandFilterId = id
			}
			// 策略映射不到时保留原 ID：接入时找不到策略按最严格处理
			if id, found := strategyIdMapping[item.StrategyId]; found {
				item.StrategyId = id
			}
			// 授权 ID 由资产、用户、用户组派生，接入时按此 ID 查找授权（GetAuthorised），不能用随机 ID
			if item.NodeId != "" {
				item.ID = utils.Sign([]string{nodeGrantKey(item.NodeId), item.UserId, item.UserGroupId})
			} else {
				item.ID = utils.Sign([]string{item.AssetId, item.UserId, item.UserGroupId})
			}
			if existing(ctx, "authorised", "id = ?", item.ID) != "" {
				continue
			}
			item.Created = common.NowJsonTime()
			if err := repository.AuthorisedRepository.Create(ctx, &item); err != nil {
				return err
			}
		}

		// 账号模板：保留原 ID（资产账号按 ID 关联模板），本实例已有同 ID 的模板时不覆盖；应用范围映射到恢复后的资产和节点
		for _, item := range backup.AccountTemplates {
			ctx, ok := in(item.OrgId)
			if !ok {
				continue
			}
			if existing(ctx, "account_templates", "id = ?", item.ID) != "" {
				continue
			}
			if err := normalizeTemplate(&item); err != nil {
				warnings = append(warnings, "账号模板「"+item.Name+"」未恢复："+err.Error())
				continue
			}
			item.Encrypted = false
			if err := AccountTemplateService.Encrypt(&item, config.GlobalCfg.EncryptionPassword); err != nil {
				return err
			}
			if err := repository.AccountTemplateRepository.Create(ctx, &item); err != nil {
				return err
			}
			for _, target := range backup.AccountTemplateTargets {
				if target.TemplateId != item.ID {
					continue
				}
				var ok bool
				if target.TargetType == "node" {
					target.TargetId, ok = nodeIdMapping[target.TargetId]
				} else {
					target.TargetId, ok = assetIdMapping[target.TargetId]
				}
				if !ok {
					continue
				}
				target.ID = utils.UUID()
				if err := repository.AccountTemplateRepository.CreateTarget(ctx, &target); err != nil {
					return err
				}
			}
		}

		// 录像对象存储配置：本实例尚未配置时恢复（密钥用本实例的密钥重新加密，未授权时恢复为关闭）
		if backup.ObjectStorage != nil && existing(ctx, "object_storage_configs", "id = ?", model.ObjectStorageID) == "" {
			if err := RecordingStorageService.RestoreConfig(ctx, backup.ObjectStorage); err != nil {
				return err
			}
		}

		for _, item := range backup.Jobs {
			if item.Func == nt.FuncCheckAssetStatusJob {
				continue
			}
			ctx, ok := in(item.OrgId)
			if !ok {
				continue
			}
			item.OrgId = orgctx.OrgID(ctx)
			if existing(ctx, "jobs", "name = ? and func = ?", item.Name, item.Func) != "" {
				continue
			}
			item.ID = utils.UUID()
			if item.ResourceIds != "" {
				var newResourceIds = make([]string, 0)
				for _, resourceId := range strings.Split(item.ResourceIds, ",") {
					if id, ok := assetIdMapping[resourceId]; ok {
						newResourceIds = append(newResourceIds, id)
					}
				}
				item.ResourceIds = strings.Join(newResourceIds, ",")
			}
			// 先以停止状态写入，提交后再启动，避免回滚时定时器里残留任务
			running := item.Status == nt.JobStatusRunning
			item.Status = nt.JobStatusNotRunning
			item.CronJobId = 0
			if err := JobService.Create(ctx, &item); err != nil {
				// 未授权的 Shell 任务等：跳过该任务，不让整个恢复失败
				warnings = append(warnings, "计划任务「"+item.Name+"」未恢复："+err.Error())
				continue
			}
			if running {
				runningJobs = append(runningJobs, item)
			}
		}
		if skippedOrg > 0 {
			warnings = append(warnings, fmt.Sprintf("有 %d 条记录属于不可用的组织（未开通多组织），未恢复", skippedOrg))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("有 %d 条记录在本实例中已存在，未重复导入", skipped))
	}

	for _, rule := range rules {
		security.GlobalSecurityManager.Add(rule)
	}
	for _, job := range runningJobs {
		if err := JobService.ChangeStatusById(orgctx.WithOrg(context.Background(), job.OrgId), job.ID, nt.JobStatusRunning); err != nil {
			warnings = append(warnings, "计划任务已恢复但未能启动："+err.Error())
		}
	}
	if len(backup.Storages) > 0 {
		// 为恢复出的文件空间创建磁盘目录
		if err := StorageService.InitStorages(); err != nil {
			warnings = append(warnings, "初始化文件空间失败："+err.Error())
		}
	}
	return warnings, nil
}
