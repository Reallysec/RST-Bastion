// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package dbproxy

import (
	"context"

	"next-terminal/server/common"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

// ruleTemplateProperty 记录已创建过规则模板（管理员删除模板后不再重建）
const ruleTemplateProperty = "dbproxy-rule-template"

// RuleTemplateName 内置的数据库命令过滤器模板
const RuleTemplateName = "数据库推荐规则（模板）"

// ruleTemplate 拒绝过滤规则看不到内容的写法与高危的服务器级操作。
// 存储过程、函数、触发器、事件、规则的定义体，动态 SQL（PREPARE / EXECUTE、DO 块）和 Redis 脚本在执行时才展开，
// 代理只能看到外层的语句，按语句写的规则拦不住其中的内容，见 docs/DATABASE_ACCESS.md
var ruleTemplate = []string{
	// Redis 脚本与函数
	`^(EVAL|EVALSHA|EVAL_RO|EVALSHA_RO|FCALL|FCALL_RO|FUNCTION|SCRIPT)(\s|$)`,
	// 动态 SQL 与调用存储过程（MySQL PREPARE … FROM @v、EXECUTE、CALL；PostgreSQL PREPARE / EXECUTE / CALL）
	`^(PREPARE|EXECUTE|CALL)\b`,
	// PostgreSQL 匿名代码块
	`^DO\b`,
	// 定义存储代码：过程、函数、触发器、事件、规则
	`^(CREATE|ALTER)\s+(OR\s+REPLACE\s+)?(DEFINER\s*=\s*\S+\s+)?(EVENT|TRIGGER|PROCEDURE|FUNCTION|RULE|AGGREGATE)\b`,
	// 读写数据库服务器上的文件
	`\b(INTO\s+(OUTFILE|DUMPFILE)|LOAD_FILE\s*\(|LOAD\s+DATA|LOAD\s+XML)|\b(pg_read_file|pg_read_binary_file|pg_ls_dir|lo_import|lo_export)\s*\(|\bCOPY\b.*\bPROGRAM\b`,
	// Redis 服务器级操作
	`^(FLUSHALL|FLUSHDB|SHUTDOWN|DEBUG|MODULE|SLAVEOF|REPLICAOF|MIGRATE|CONFIG\s+SET|CONFIG\s+REWRITE|ACL\s+(SETUSER|DELUSER|LOAD|SAVE))\b`,
}

// seedRuleTemplate 首次启动时创建命令过滤器模板，管理员可在授权时绑定或复制后修改
func seedRuleTemplate() {
	// 模板建在默认组织（启动时执行）
	ctx := orgctx.WithOrg(context.Background(), orgctx.DefaultOrgID)
	if p, err := repository.PropertyRepository.FindByName(ctx, ruleTemplateProperty); err == nil && p.Value != "" {
		return
	}
	f := &model.CommandFilter{ID: utils.UUID(), Name: RuleTemplateName, Created: common.NowJsonTime()}
	if err := repository.CommandFilterRepository.Create(ctx, f); err != nil {
		log.Error("创建数据库命令过滤器模板失败", log.NamedError("err", err))
		return
	}
	for i, re := range ruleTemplate {
		r := &model.CommandFilterRule{
			ID:              utils.UUID(),
			CommandFilterId: f.ID,
			Type:            model.CommandRuleTypeRegexp,
			Command:         re,
			Action:          model.CommandRuleReject,
			Priority:        (i + 1) * 10,
			Enabled:         true,
			Created:         common.NowJsonTime(),
		}
		if err := repository.CommandFilterRepository.CreateRule(ctx, r); err != nil {
			log.Error("创建数据库命令过滤规则模板失败", log.NamedError("err", err))
			return
		}
	}
	if err := repository.PropertyRepository.Create(ctx, &model.Property{Name: ruleTemplateProperty, Value: f.ID}); err != nil {
		log.Error("保存数据库命令过滤器模板标记失败", log.NamedError("err", err))
	}
}
