// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// 短信验证码（多因素认证）：阿里云短信（Dysmsapi SendSms，V3 签名 ACS3-HMAC-SHA256）
// 与腾讯云短信（SendSms 2021-01-11，TC3-HMAC-SHA256），签名按两家官方文档实现，不引入 SDK。

// 短信配置项
const (
	PropSmsProvider    = "sms-provider" // aliyun | tencent
	PropSmsAccessKeyID = "sms-access-key-id"
	PropSmsAccessKey   = "sms-access-key-secret"
	PropSmsSignName    = "sms-sign-name"
	PropSmsTemplate    = "sms-template-code"
	PropSmsTemplateVar = "sms-template-param" // 阿里云模板里验证码变量名，默认 code
	PropSmsSdkAppID    = "sms-sdk-app-id"     // 腾讯云 SmsSdkAppId
	PropSmsRegion      = "sms-region"         // 腾讯云地域，默认 ap-guangzhou
	PropSmsEndpoint    = "sms-endpoint"       // 接口地址，留空用官方地址
	PropSmsCodeTTL     = "sms-code-ttl"       // 验证码有效期（分钟）
)

const (
	SmsAliyun  = "aliyun"
	SmsTencent = "tencent"

	aliyunSmsEndpoint  = "https://dysmsapi.aliyuncs.com"
	tencentSmsEndpoint = "https://sms.tencentcloudapi.com"
)

// SmsConfig 短信服务商配置
type SmsConfig struct {
	Provider    string
	AccessKeyID string
	AccessKey   string
	SignName    string
	Template    string
	TemplateVar string
	SdkAppID    string
	Region      string
	Endpoint    string
}

var phonePattern = regexp.MustCompile(`^\+?[0-9]{6,20}$`)

// NormalizePhone 校验并规范化手机号：去掉空格和横线，只允许数字和开头的 +；空值表示清除
func NormalizePhone(raw string) (string, error) {
	s := strings.NewReplacer(" ", "", "-", "").Replace(strings.TrimSpace(raw))
	if s == "" {
		return "", nil
	}
	if !phonePattern.MatchString(s) {
		return "", errors.New("手机号格式不正确")
	}
	return s, nil
}

// MaskPhone 只显示前 3 位和后 4 位
func MaskPhone(p string) string {
	if len(p) <= 7 {
		return strings.Repeat("*", len(p))
	}
	return p[:3] + strings.Repeat("*", len(p)-7) + p[len(p)-4:]
}

// aliyunPhone 阿里云：国内号码 11 位（去掉 +86），国际号码为区号加号码、不带 +
func aliyunPhone(p string) string {
	p = strings.TrimPrefix(p, "+86")
	return strings.TrimPrefix(p, "+")
}

// tencentPhone 腾讯云：E.164（+86 开头）；没有 + 的号码按国内号码处理
func tencentPhone(p string) string {
	if strings.HasPrefix(p, "+") {
		return p
	}
	return "+86" + strings.TrimPrefix(p, "86")
}

var smsService = &smsSender{client: &http.Client{Timeout: 10 * time.Second}, now: time.Now, nonce: NewToken}

type smsSender struct {
	client *http.Client
	now    func() time.Time
	nonce  func() string
}

// LoadSmsConfig 读取并校验短信配置
func LoadSmsConfig() (SmsConfig, error) {
	secret, err := PropertyService.Secret(PropSmsAccessKey)
	if err != nil {
		return SmsConfig{}, err
	}
	c := SmsConfig{
		Provider:    PropertyService.String(PropSmsProvider, SmsAliyun),
		AccessKeyID: PropertyService.String(PropSmsAccessKeyID, ""),
		AccessKey:   secret,
		SignName:    PropertyService.String(PropSmsSignName, ""),
		Template:    PropertyService.String(PropSmsTemplate, ""),
		TemplateVar: PropertyService.String(PropSmsTemplateVar, "code"),
		SdkAppID:    PropertyService.String(PropSmsSdkAppID, ""),
		Region:      PropertyService.String(PropSmsRegion, "ap-guangzhou"),
	}
	def := aliyunSmsEndpoint
	switch c.Provider {
	case SmsAliyun:
	case SmsTencent:
		def = tencentSmsEndpoint
		if c.SdkAppID == "" {
			return SmsConfig{}, errors.New("短信配置不完整：请填写 SmsSdkAppId")
		}
	default:
		return SmsConfig{}, errors.New("不支持的短信服务商")
	}
	if c.Endpoint, err = baseURL(PropertyService.String(PropSmsEndpoint, ""), def); err != nil {
		return SmsConfig{}, err
	}
	if c.AccessKeyID == "" || c.AccessKey == "" || c.Template == "" || c.SignName == "" {
		return SmsConfig{}, errors.New("短信配置不完整")
	}
	return c, nil
}

// Send 发送验证码短信
func (s *smsSender) Send(ctx context.Context, cfg SmsConfig, phone, code string) error {
	switch cfg.Provider {
	case SmsAliyun:
		return s.sendAliyun(ctx, cfg, phone, code)
	case SmsTencent:
		return s.sendTencent(ctx, cfg, phone, code)
	}
	return errors.New("不支持的短信服务商")
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// rfc3986 阿里云规范化查询串的编码：A-Z a-z 0-9 - _ . ~ 不编码，空格编码为 %20
func rfc3986(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// aliyunSign 阿里云 V3 签名，返回 Authorization 头。headers 的键须为小写，且只含参与签名的头
// （host、x-acs-*，有 body 时还有 content-type）
func aliyunSign(method, path string, query url.Values, headers map[string]string, payloadHash, akID, akSecret string) string {
	keys := make([]string, 0, len(query))
	for k := range query {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, rfc3986(k)+"="+rfc3986(query.Get(k)))
	}
	hk := make([]string, 0, len(headers))
	for k := range headers {
		hk = append(hk, k)
	}
	sort.Strings(hk)
	var canonHeaders strings.Builder
	for _, k := range hk {
		canonHeaders.WriteString(k + ":" + strings.TrimSpace(headers[k]) + "\n")
	}
	signed := strings.Join(hk, ";")
	canonical := strings.Join([]string{method, path, strings.Join(parts, "&"), canonHeaders.String(), signed, payloadHash}, "\n")
	sts := "ACS3-HMAC-SHA256\n" + sha256Hex([]byte(canonical))
	sig := hex.EncodeToString(hmacSHA256([]byte(akSecret), sts))
	return "ACS3-HMAC-SHA256 Credential=" + akID + ",SignedHeaders=" + signed + ",Signature=" + sig
}

func (s *smsSender) sendAliyun(ctx context.Context, cfg SmsConfig, phone, code string) error {
	param, _ := json.Marshal(map[string]string{cfg.TemplateVar: code})
	q := url.Values{
		"PhoneNumbers":  {aliyunPhone(phone)},
		"SignName":      {cfg.SignName},
		"TemplateCode":  {cfg.Template},
		"TemplateParam": {string(param)},
	}
	u, _ := url.Parse(cfg.Endpoint + "/")
	emptyHash := sha256Hex(nil)
	headers := map[string]string{
		"host":                  u.Host,
		"x-acs-action":          "SendSms",
		"x-acs-version":         "2017-05-25",
		"x-acs-date":            s.now().UTC().Format("2006-01-02T15:04:05Z"),
		"x-acs-signature-nonce": s.nonce(),
		"x-acs-content-sha256":  emptyHash,
	}
	// 规范化路径与实际请求的路径一致（自定义接口地址可以带路径，例如经代理转发）
	auth := aliyunSign(http.MethodPost, u.EscapedPath(), q, headers, emptyHash, cfg.AccessKeyID, cfg.AccessKey)
	// 编码与签名一致（%20 而不是 +），服务端解码后与签名时的参数相同
	parts := []string{}
	for k := range q {
		parts = append(parts, rfc3986(k)+"="+rfc3986(q.Get(k)))
	}
	sort.Strings(parts)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String()+"?"+strings.Join(parts, "&"), nil)
	if err != nil {
		return err
	}
	for k, v := range headers {
		if k != "host" {
			req.Header.Set(k, v)
		}
	}
	req.Header.Set("Authorization", auth)
	var r struct {
		Code    string `json:"Code"`
		Message string `json:"Message"`
	}
	if err := s.do(req, &r); err != nil {
		return err
	}
	if r.Code != "OK" {
		return fmt.Errorf("阿里云短信发送失败（%s）", safeCode(r.Code))
	}
	return nil
}

// tencentSign 腾讯云 TC3-HMAC-SHA256 签名，返回 Authorization 头（签名头 content-type;host;x-tc-action，与官方示例一致）
func tencentSign(host, service, action, contentType, payloadHash string, timestamp int64, secretID, secretKey string) string {
	date := time.Unix(timestamp, 0).UTC().Format("2006-01-02")
	canonical := "POST\n/\n\ncontent-type:" + contentType + "\nhost:" + host + "\nx-tc-action:" + strings.ToLower(action) +
		"\n\ncontent-type;host;x-tc-action\n" + payloadHash
	scope := date + "/" + service + "/tc3_request"
	sts := "TC3-HMAC-SHA256\n" + strconv.FormatInt(timestamp, 10) + "\n" + scope + "\n" + sha256Hex([]byte(canonical))
	k := hmacSHA256([]byte("TC3"+secretKey), date)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "tc3_request")
	sig := hex.EncodeToString(hmacSHA256(k, sts))
	return "TC3-HMAC-SHA256 Credential=" + secretID + "/" + scope + ", SignedHeaders=content-type;host;x-tc-action, Signature=" + sig
}

func (s *smsSender) sendTencent(ctx context.Context, cfg SmsConfig, phone, code string) error {
	payload, _ := json.Marshal(map[string]any{
		"PhoneNumberSet":   []string{tencentPhone(phone)},
		"SmsSdkAppId":      cfg.SdkAppID,
		"SignName":         cfg.SignName,
		"TemplateId":       cfg.Template,
		"TemplateParamSet": []string{code},
	})
	u, _ := url.Parse(cfg.Endpoint + "/")
	const contentType = "application/json; charset=utf-8"
	ts := s.now().Unix()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-TC-Action", "SendSms")
	req.Header.Set("X-TC-Version", "2021-01-11")
	req.Header.Set("X-TC-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("X-TC-Region", cfg.Region)
	req.Header.Set("Authorization", tencentSign(u.Host, "sms", "SendSms", contentType, sha256Hex(payload), ts, cfg.AccessKeyID, cfg.AccessKey))
	var r struct {
		Response struct {
			Error *struct {
				Code string `json:"Code"`
			} `json:"Error"`
			SendStatusSet []struct {
				Code string `json:"Code"`
			} `json:"SendStatusSet"`
		} `json:"Response"`
	}
	if err := s.do(req, &r); err != nil {
		return err
	}
	if r.Response.Error != nil {
		return fmt.Errorf("腾讯云短信发送失败（%s）", safeCode(r.Response.Error.Code))
	}
	if len(r.Response.SendStatusSet) == 0 || r.Response.SendStatusSet[0].Code != "Ok" {
		c := ""
		if len(r.Response.SendStatusSet) > 0 {
			c = r.Response.SendStatusSet[0].Code
		}
		return fmt.Errorf("腾讯云短信发送失败（%s）", safeCode(c))
	}
	return nil
}

func (s *smsSender) do(req *http.Request, out any) error {
	resp, err := s.client.Do(req)
	if err != nil {
		return errors.New("连接短信服务失败")
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return errors.New("读取短信服务的响应失败")
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("短信服务返回 HTTP %d", resp.StatusCode)
	}
	return nil
}

func init() {
	registerEncryptedProperties(PropSmsAccessKey)
	defaultProperties[PropSmsCodeTTL] = "5"
}

// baseURL 校验管理员填写的平台地址：http(s) 绝对地址，返回去掉末尾斜杠的值
func baseURL(raw, def string) (string, error) {
	if raw == "" {
		return def, nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", errors.New("平台地址必须是 http:// 或 https:// 开头的完整地址")
	}
	return strings.TrimRight(raw, "/"), nil
}

// safeCode 平台返回的错误码只保留安全字符写进日志
func safeCode(code string) string {
	if code == "" {
		return "未知错误"
	}
	var b strings.Builder
	for _, r := range code {
		if b.Len() >= 64 {
			break
		}
		if r == '.' || r == '_' || r == '-' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			b.WriteRune(r)
		}
	}
	return b.String()
}
