// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

// 录像对象存储；会话共享留在核心的菜单与授权文案
const en: Record<string, string> = {
  // 菜单
  "协作者": "Participants",
  "协作记录": "Collaboration log",
  "下载录像": "Download recording",
  "录像存储": "Recording storage",

  // 授权
  "会话共享协作": "Session sharing",
  "在线会话共享观看与协同操作": "Watch or co-operate live sessions",

  // 通用
  "共享": "Share",
  "选择用户": "Select users",
  "权限": "Permission",
  "1 小时": "1 hour",
  "4 小时": "4 hours",
  "移出": "Remove",

  // 录像存储设置
  "会话结束后上传录像": "Upload recordings after sessions end",
  "服务地址": "Endpoint",
  "存储桶": "Bucket",
  "{key}，留空表示不修改": "{key}, leave blank to keep",
  "保留本地副本": "Keep local copy",
  "关闭时上传并校验成功后删除本地录像": "When off, local recordings are deleted after a verified upload",
  "区域": "Region",
  "对象键前缀": "Key prefix",
  "路径风格访问": "Path-style access",
  "MinIO 等私有部署通常需要开启": "Usually required for MinIO and other self-hosted storage",
  "连接成功，可以读写存储桶": "Connected. The bucket is readable and writable",
  "上传状态": "Upload status",
  "已上传 {n}": "Uploaded {n}",
  "等待上传 {n}": "Pending {n}",
  "失败 {n}": "Failed {n}",
  "等待删除 {n}": "Deleting {n}",
  "上传已有录像": "Upload existing recordings",
  "已排队上传 {queued} 个录像，重试 {retried} 个": "Queued {queued} recordings, retrying {retried}",

  "没有匹配的用户": "No matching users",

  // 后端提示
  "原地址 {endpoint} 上还有 {count} 个录像，改回原地址前无法回放或删除": "{count} recordings are still stored at {endpoint}. They can't be played or deleted until you switch back",
  "录像存放在 {endpoint}，与当前配置的对象存储地址不同": "The recording is stored at {endpoint}, not the configured storage endpoint",
  "校验失败：对象大小不一致（本地 {local} 字节，远端 {remote} 字节）": "Verification failed: size mismatch (local {local} bytes, remote {remote} bytes)",
  "会话不支持协同输入": "This session doesn't accept shared input",
  "请填写对象存储地址": "Enter the storage endpoint",
  "对象存储地址格式不正确，应为 https://host[:port]": "Invalid endpoint. Use https://host[:port]",
  "对象键前缀不正确": "Invalid key prefix",
  "请填写存储桶": "Enter the bucket",
  "对象存储地址或证书校验已变更，请重新填写 Secret Key": "The endpoint or certificate verification changed. Re-enter the secret key",
  "请填写 Access Key 与 Secret Key": "Enter the access key and secret key",
  "连接对象存储失败": "Failed to connect to object storage",
  "存储桶不存在": "Bucket not found",
  "写入测试对象失败": "Failed to write a test object",
  "读取测试对象失败": "Failed to read the test object",
  "删除测试对象失败": "Failed to delete the test object",
  "校验失败": "Verification failed",
  "请先启用对象存储": "Enable object storage first",
  "本地录像不存在": "The local recording doesn't exist",
  "上传失败": "Upload failed",
  "删除远端录像失败": "Failed to delete the remote recording",
  "读取远端录像失败": "Failed to read the remote recording",
  "对象存储未配置，无法读取已上传的录像": "Object storage isn't configured, so uploaded recordings can't be read",
  "录像文件不存在": "Recording file not found",
  "该会话没有录像": "This session has no recording",
}

export default en
