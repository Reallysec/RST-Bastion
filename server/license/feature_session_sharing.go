// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package license

// 会话共享协作（在线会话分享给其他用户只读观看或协同操作）。单独一个文件登记，
// 避免与其他增强能力在 EnhancedFeatures / featureNames 的同一行上冲突；键签进令牌后不能改名
const FeatureSessionSharing = "session_sharing"

func init() {
	EnhancedFeatures = append(EnhancedFeatures, FeatureSessionSharing)
	featureNames[FeatureSessionSharing] = "会话共享协作"
}
