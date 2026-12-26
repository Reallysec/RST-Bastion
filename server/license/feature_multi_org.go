// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package license

// 多组织与组织角色（RBAC）。单独一个文件登记，
// 避免与其他增强能力在 EnhancedFeatures / featureNames 的同一行上冲突；键签进令牌后不能改名
const FeatureMultiOrg = "multi_org"

func init() {
	EnhancedFeatures = append(EnhancedFeatures, FeatureMultiOrg)
	featureNames[FeatureMultiOrg] = "多组织"
}
