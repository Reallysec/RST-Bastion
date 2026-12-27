// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package license

// 合规报表（按时间范围汇总审计数据，可打印、导出，可每月自动生成）。
// 键签进令牌后不能改名
const FeatureComplianceReports = "compliance_reports"

func init() {
	EnhancedFeatures = append(EnhancedFeatures, FeatureComplianceReports)
	featureNames[FeatureComplianceReports] = "合规报表"
}
