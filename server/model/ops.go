// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package model

import "next-terminal/server/common"

// 文件分发与剧本（专业版 file_distribution）：上传一次文件分发到多台资产；剧本按顺序执行脚本、分发文件，
// 可以立即执行，也可以作为计划任务运行。每次执行记一条执行记录，每台资产每个步骤一条结果。

// 剧本步骤类型
const (
	OpsStepShell = "shell" // 执行脚本（经 sh -s 从标准输入送入）
	OpsStepFile  = "file"  // 分发文件（SFTP）
)

// 已存在同名文件时
const (
	OpsOverwrite = "overwrite" // 覆盖（先写临时文件再改名替换）
	OpsSkip      = "skip"      // 跳过
)

// 执行记录的类型与触发方式
const (
	OpsKindDistribution = "distribution"
	OpsKindPlaybook     = "playbook"

	OpsTriggerManual = "manual"
	OpsTriggerJob    = "job"
)

// 执行与结果状态
const (
	OpsPending = "pending"
	OpsRunning = "running"
	OpsSuccess = "success"
	OpsFailed  = "failed"
	OpsPartial = "partial" // 部分资产失败
	OpsSkipped = "skipped" // 前面的步骤失败且没有设置失败后继续
)

// OpsFile 上传到堡垒机、等待分发的文件。内容保存在数据目录的 ops-files/<id>
type OpsFile struct {
	ID      string          `gorm:"primaryKey;type:varchar(36)" json:"id"`
	OrgId   string          `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	Name    string          `gorm:"type:varchar(255)" json:"name"`
	Size    int64           `json:"size"`
	Sha256  string          `gorm:"type:varchar(64)" json:"sha256"`
	Creator string          `gorm:"type:varchar(36);index" json:"creator"`
	Created common.JsonTime `json:"created"`
}

func (m OpsFile) TableName() string {
	return "ops_files"
}

// PlaybookStep 剧本里的一个步骤（以 JSON 保存在 Playbook.Steps）
type PlaybookStep struct {
	Name string `json:"name"`
	Type string `json:"type"` // shell / file
	// 执行脚本
	Script string `json:"script,omitempty"`
	// 超时（秒），0 为默认 600
	Timeout int `json:"timeout,omitempty"`
	// 分发文件
	FileIds   []string `json:"fileIds,omitempty"`
	TargetDir string   `json:"targetDir,omitempty"`
	Owner     string   `json:"owner,omitempty"`     // 属主，如 root 或 app:app，为空不修改
	Mode      string   `json:"mode,omitempty"`      // 权限，八进制如 0644，为空不修改
	Overwrite string   `json:"overwrite,omitempty"` // overwrite / skip
	Verify    bool     `json:"verify,omitempty"`    // 写入后读回校验 SHA-256
	// 本步骤失败后继续执行后面的步骤（默认停止该资产后面的步骤）
	ContinueOnError bool `json:"continueOnError,omitempty"`
}

// Playbook 剧本：按顺序执行的步骤
type Playbook struct {
	ID          string `gorm:"primaryKey;type:varchar(36)" json:"id"`
	OrgId       string `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	Name        string `gorm:"type:varchar(200)" json:"name"`
	Description string `gorm:"type:varchar(500)" json:"description"`
	// 登录账号：资产上该用户名的账号，为空用资产的默认账号
	Account string          `gorm:"type:varchar(200)" json:"account"`
	Steps   string          `gorm:"type:text" json:"-"`
	Created common.JsonTime `json:"created"`
	Updated common.JsonTime `json:"updated"`
}

func (m Playbook) TableName() string {
	return "playbooks"
}

// OpsRun 一次文件分发或剧本执行
type OpsRun struct {
	ID         string `gorm:"primaryKey;type:varchar(36)" json:"id"`
	OrgId      string `gorm:"type:varchar(36);index" json:"orgId"` // 所属组织（docs/MULTI_ORG.md）
	Kind       string `gorm:"type:varchar(20);index" json:"kind"`
	Name       string `gorm:"type:varchar(200)" json:"name"`
	PlaybookId string `gorm:"type:varchar(36);index" json:"playbookId"`
	// 执行时的步骤快照（JSON），之后修改剧本不影响记录
	Steps      string          `gorm:"type:text" json:"-"`
	Account    string          `gorm:"type:varchar(200)" json:"account"`
	AssetIds   string          `gorm:"type:text" json:"-"`
	NodeIds    string          `gorm:"type:text" json:"-"`
	Trigger    string          `gorm:"type:varchar(20)" json:"trigger"`
	JobId      string          `gorm:"type:varchar(36)" json:"jobId"`
	OperatorId string          `gorm:"type:varchar(36)" json:"operatorId"`
	Operator   string          `gorm:"type:varchar(200)" json:"operator"`
	Status     string          `gorm:"type:varchar(20);index" json:"status"`
	Total      int             `json:"total"`
	Succeeded  int             `json:"succeeded"`
	Failed     int             `json:"failed"`
	Created    common.JsonTime `json:"created"`
	Finished   common.JsonTime `json:"finished"`
}

func (m OpsRun) TableName() string {
	return "ops_runs"
}

// OpsRunResult 一台资产上一个步骤的结果
type OpsRunResult struct {
	ID        string          `gorm:"primaryKey;type:varchar(36)" json:"id"`
	RunId     string          `gorm:"type:varchar(36);index" json:"runId"`
	AssetId   string          `gorm:"type:varchar(36)" json:"assetId"`
	AssetName string          `gorm:"type:varchar(500)" json:"assetName"`
	StepIndex int             `json:"stepIndex"`
	StepName  string          `gorm:"type:varchar(200)" json:"stepName"`
	StepType  string          `gorm:"type:varchar(20)" json:"stepType"`
	Status    string          `gorm:"type:varchar(20)" json:"status"`
	Message   string          `gorm:"type:text" json:"message"`
	Started   common.JsonTime `json:"started"`
	Finished  common.JsonTime `json:"finished"`
}

func (m OpsRunResult) TableName() string {
	return "ops_run_results"
}
