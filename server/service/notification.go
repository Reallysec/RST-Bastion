// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"next-terminal/server/branding"
	"next-terminal/server/common"
	"next-terminal/server/common/orgctx"
	"next-terminal/server/i18n"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"
)

// 通知事件
const (
	EventTicketSubmitted = "ticket_submitted" // 有新的资产申请（发给审批人）
	EventTicketHandled   = "ticket_handled"   // 工单已审批（发给申请人）
	EventLoginReview     = "login_review"     // 登录等待审批（发给审批人）
	EventCommandReview   = "command_review"   // 命令等待复核（发给审批人）
	EventCommandAlert    = "command_alert"    // 命中告警规则的命令（发给命令审批人）
	EventAuditForward    = "audit_forward"    // 审计日志外发持续失败、恢复（发给超级管理员）
)

// NotifyEvents 可配置通知渠道的事件
var NotifyEvents = []string{EventTicketSubmitted, EventTicketHandled, EventLoginReview, EventCommandReview, EventCommandAlert, EventAuditForward}

// 通知渠道
const (
	ChannelInApp   = "inapp"
	ChannelEmail   = "email"
	ChannelWebhook = "webhook"
)

// 通知配置项
const (
	// PropNotifyPrefix 每个事件的渠道：notify-<事件>，逗号分隔；未设置时只发站内通知
	PropNotifyPrefix = "notify-"
	// PropNotifyWebhookURL Webhook 地址（企业微信、钉钉、飞书机器人地址里带有令牌，按密钥保存，不回显）
	PropNotifyWebhookURL = "notify-webhook-url"
	// PropNotifyWebhookType generic（通用 JSON）| wecom | dingtalk | feishu
	PropNotifyWebhookType = "notify-webhook-type"
	// PropNotifyWebhookSecret 签名密钥：通用 Webhook 用 HMAC-SHA256 签名请求头，钉钉、飞书按各自的加签方式
	PropNotifyWebhookSecret = "notify-webhook-secret"
)

var NotificationService = new(notificationService)

type notificationService struct{}

// Message 一条通知。Title、Content 存中文（站内通知由网页按查看者的语言翻译，邮件和 Webhook 按系统语言翻译）
type Message struct {
	Event   string
	Title   string
	Content string
	Link    string // 控制台内的路径，如 /tickets/inbox
	Data    map[string]interface{}
}

// Channels 事件启用的渠道
func (s notificationService) Channels(event string) []string {
	p, err := repository.PropertyRepository.FindByName(context.TODO(), PropNotifyPrefix+event)
	if err != nil {
		return []string{ChannelInApp}
	}
	var out []string
	for _, c := range strings.Split(p.Value, ",") {
		c = strings.TrimSpace(c)
		if c == ChannelInApp || c == ChannelEmail || c == ChannelWebhook {
			out = append(out, c)
		}
	}
	return out
}

// Notify 按事件配置的渠道发送通知。站内通知同步写入；邮件、Webhook 在后台发送，失败只记日志，不影响业务
func (s notificationService) Notify(userIds []string, m Message) {
	channels := s.Channels(m.Event)
	userIds = uniqueNonEmpty(userIds)
	if slices.Contains(channels, ChannelInApp) && len(userIds) > 0 {
		items := make([]model.Notification, 0, len(userIds))
		for _, u := range userIds {
			items = append(items, model.Notification{ID: utils.UUID(), UserId: u, Event: m.Event, Title: m.Title,
				Content: m.Content, Link: m.Link, Created: common.NowJsonTime()})
		}
		if err := repository.NotificationRepository.CreateInBatches(context.TODO(), items); err != nil {
			log.Error("保存站内通知失败", log.NamedError("err", err))
		}
	}
	if slices.Contains(channels, ChannelEmail) && len(userIds) > 0 {
		go s.sendEmails(userIds, m)
	}
	if slices.Contains(channels, ChannelWebhook) {
		go func() {
			if err := s.SendWebhook(m); err != nil {
				log.Warn("发送 Webhook 通知失败", log.NamedError("err", err))
			}
		}()
	}
}

func uniqueNonEmpty(ids []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, id := range ids {
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// absLink 控制台路径加上外部访问地址；未设置外部访问地址时只给路径
func absLink(link string) string {
	if link == "" {
		return ""
	}
	return PropertyService.ExternalURL() + link
}

// outboundText 发往邮件、Webhook 的正文（按系统语言）
func outboundText(m Message) (string, string) {
	title := i18n.Msg(m.Title)
	text := i18n.Msg(m.Content)
	if l := absLink(m.Link); l != "" {
		text += "\n" + l
	}
	return title, text
}

func (s notificationService) sendEmails(userIds []string, m Message) {
	title, text := outboundText(m)
	for _, id := range userIds {
		u, err := repository.UserRepository.FindById(context.TODO(), id)
		if err != nil || strings.TrimSpace(u.Mail) == "" || u.Mail == "-" {
			continue
		}
		if err := MailService.Send(u.Mail, "["+branding.Name+"] "+title, text); err != nil {
			log.Warn("发送通知邮件失败", log.String("user", u.Username), log.NamedError("err", err))
		}
	}
}

// webhookClient 不跟随重定向：重定向会把请求体（含签名）转发到别的地址。
// 内网地址照常允许：管理员可能配置内网的 IM 网关
var webhookClient = &http.Client{
	Timeout:       10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// webhookError 去掉错误里的 Webhook 地址：机器人地址里带着访问令牌，不能出现在日志和接口返回里
func webhookError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("请求 Webhook 失败：%v", ue.Err)
	}
	return err
}

// SendWebhook 发送 Webhook 通知；未配置地址时返回错误
func (s notificationService) SendWebhook(m Message) error {
	target, err := PropertyService.Secret(PropNotifyWebhookURL)
	if err != nil {
		return err
	}
	if target == "" {
		return errors.New("未配置 Webhook 地址")
	}
	secret, err := PropertyService.Secret(PropNotifyWebhookSecret)
	if err != nil {
		return err
	}
	req, err := buildWebhookRequest(PropertyService.String(PropNotifyWebhookType, "generic"), target, secret, m, time.Now())
	if err != nil {
		return err
	}
	resp, err := webhookClient.Do(req)
	if err != nil {
		return webhookError(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Webhook 返回 HTTP %d", resp.StatusCode)
	}
	// 机器人接口出错时仍返回 200，错误码在响应里
	var r struct {
		ErrCode *int   `json:"errcode"`
		Code    *int   `json:"code"`
		ErrMsg  string `json:"errmsg"`
		Msg     string `json:"msg"`
	}
	if json.Unmarshal(body, &r) == nil {
		if r.ErrCode != nil && *r.ErrCode != 0 {
			return fmt.Errorf("Webhook 返回错误：%d %s", *r.ErrCode, r.ErrMsg)
		}
		if r.Code != nil && *r.Code != 0 {
			return fmt.Errorf("Webhook 返回错误：%d %s", *r.Code, r.Msg)
		}
	}
	return nil
}

func webhookHMAC(key, msg []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(msg)
	return h.Sum(nil)
}

// buildWebhookRequest 按 Webhook 类型组装请求：
//   - generic：JSON {event,title,content,link,time,data}；设置了密钥时加请求头
//     X-Bastion-Timestamp（Unix 秒）与 X-Bastion-Signature: sha256=hex(HMAC-SHA256(密钥, 时间戳 + "." + 请求体))
//   - wecom：企业微信群机器人文本消息
//   - dingtalk：钉钉群机器人文本消息；设置了密钥时在地址上加 timestamp、sign（加签）
//   - feishu：飞书群机器人文本消息；设置了密钥时在请求体加 timestamp、sign（签名校验）
func buildWebhookRequest(kind, target, secret string, m Message, now time.Time) (*http.Request, error) {
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("Webhook 地址必须是 http:// 或 https:// 开头的完整地址")
	}
	title, text := outboundText(m)
	full := title + "\n" + text
	headers := map[string]string{}
	var payload interface{}
	switch kind {
	case "wecom":
		payload = map[string]interface{}{"msgtype": "text", "text": map[string]string{"content": full}}
	case "dingtalk":
		payload = map[string]interface{}{"msgtype": "text", "text": map[string]string{"content": full}}
		if secret != "" {
			ts := strconv.FormatInt(now.UnixMilli(), 10)
			sign := base64.StdEncoding.EncodeToString(webhookHMAC([]byte(secret), []byte(ts+"\n"+secret)))
			q := u.Query()
			q.Set("timestamp", ts)
			q.Set("sign", sign)
			u.RawQuery = q.Encode()
		}
	case "feishu":
		body := map[string]interface{}{"msg_type": "text", "content": map[string]string{"text": full}}
		if secret != "" {
			ts := strconv.FormatInt(now.Unix(), 10)
			body["timestamp"] = ts
			body["sign"] = base64.StdEncoding.EncodeToString(webhookHMAC([]byte(ts+"\n"+secret), nil))
		}
		payload = body
	default:
		data := m.Data
		if data == nil {
			data = map[string]interface{}{}
		}
		payload = map[string]interface{}{"event": m.Event, "title": title, "content": i18n.Msg(m.Content),
			"link": absLink(m.Link), "time": now.Format(time.RFC3339), "data": data}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if (kind == "" || kind == "generic") && secret != "" {
		ts := strconv.FormatInt(now.Unix(), 10)
		headers["X-Bastion-Timestamp"] = ts
		headers["X-Bastion-Signature"] = "sha256=" + hex.EncodeToString(webhookHMAC([]byte(secret), append([]byte(ts+"."), body...)))
	}
	req, err := http.NewRequest(http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "RST-Bastion-Notifier")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return req, nil
}

// SendTest 发送测试通知：email 发到 to，webhook 发到配置的地址
func (s notificationService) SendTest(channel, to string) error {
	m := Message{Event: "test", Title: "测试通知", Content: "这是一条测试通知，收到说明通知渠道配置正确。"}
	switch channel {
	case ChannelEmail:
		if strings.TrimSpace(to) == "" || to == "-" {
			return errors.New("当前账号没有填写邮箱")
		}
		title, text := outboundText(m)
		return MailService.Send(to, "["+branding.Name+"] "+title, text)
	case ChannelWebhook:
		return s.SendWebhook(m)
	}
	return errors.New("不支持的通知渠道")
}

// DeleteExpired 清理过期的站内通知（保留 180 天）
func (s notificationService) DeleteExpired() {
	if err := repository.NotificationRepository.DeleteBefore(orgctx.Background(), time.Now().AddDate(0, 0, -180)); err != nil {
		log.Error("清理站内通知失败", log.NamedError("err", err))
	}
}
