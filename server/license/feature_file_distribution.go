// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package license

// 文件分发与剧本（批量向资产分发文件、按步骤执行脚本与分发，可作为计划任务运行）。
// 单独一个文件登记，避免与其他增强能力冲突；键签进令牌后不能改名
const FeatureFileDistribution = "file_distribution"

func init() {
	EnhancedFeatures = append(EnhancedFeatures, FeatureFileDistribution)
	featureNames[FeatureFileDistribution] = "文件分发与剧本"
}
