// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package license

// 账号自动化（账号模板、账号推送、自动改密、账号发现）。单独一个文件登记，
// 避免与其他增强能力在 EnhancedFeatures / featureNames 的同一行上冲突；键签进令牌后不能改名
const FeatureAccountAutomation = "account_automation"

func init() {
	EnhancedFeatures = append(EnhancedFeatures, FeatureAccountAutomation)
	featureNames[FeatureAccountAutomation] = "账号自动化"
}
