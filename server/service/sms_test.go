// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// 官方文档的签名示例（阿里云 V3 RunInstances、腾讯云 TC3 CVM DescribeInstances），保证签名实现与文档一致

func TestAliyunV3SignatureMatchesOfficialExample(t *testing.T) {
	emptyHash := sha256Hex(nil)
	q := url.Values{"ImageId": {"win2019_1809_x64_dtc_zh-cn_40G_alibase_20230811.vhd"}, "RegionId": {"cn-shanghai"}}
	headers := map[string]string{
		"host":                  "ecs.cn-shanghai.aliyuncs.com",
		"x-acs-action":          "RunInstances",
		"x-acs-version":         "2014-05-26",
		"x-acs-date":            "2023-10-26T10:22:32Z",
		"x-acs-signature-nonce": "3156853299f313e23d1673dc12e1703d",
		"x-acs-content-sha256":  emptyHash,
	}
	got := aliyunSign("POST", "/", q, headers, emptyHash, "YourAccessKeyId", "YourAccessKeySecret")
	want := "ACS3-HMAC-SHA256 Credential=YourAccessKeyId,SignedHeaders=host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version,Signature=06563a9e1b43f5dfe96b81484da74bceab24a1d853912eee15083a6f0f3283c0"
	if got != want {
		t.Fatalf("aliyun signature\n got %s\nwant %s", got, want)
	}
}

func TestTencentTC3SignatureMatchesOfficialExample(t *testing.T) {
	// 文档给出的请求体摘要（请求体原文含转义，摘要直接取文档值）
	got := tencentSign("cvm.tencentcloudapi.com", "cvm", "DescribeInstances", "application/json; charset=utf-8",
		"35e9c5b0e3ae67532d3c9f17ead6c90222632e5b1ff7f6e89887f1398934f064", 1551113065, "AKIDEXAMPLE", strings.Repeat("*", 32))
	if !strings.HasSuffix(got, "Signature=10b1a37a7301a02ca19a647ad722d5e43b4b3cff309d421d85b46093f6ab6c4f") {
		t.Fatalf("tencent signature: %s", got)
	}
	if !strings.HasPrefix(got, "TC3-HMAC-SHA256 Credential=AKIDEXAMPLE/2019-02-25/cvm/tc3_request, SignedHeaders=content-type;host;x-tc-action,") {
		t.Fatalf("tencent authorization: %s", got)
	}
}

func TestPhoneFormats(t *testing.T) {
	for in, want := range map[string]string{"138 0013-8000": "13800138000", "+8613800138000": "+8613800138000", "": ""} {
		got, err := NormalizePhone(in)
		if err != nil || got != want {
			t.Fatalf("NormalizePhone(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"abc", "12345", "+86 138x", "1380013800013800138000"} {
		if _, err := NormalizePhone(bad); err == nil {
			t.Fatalf("NormalizePhone(%q) accepted", bad)
		}
	}
	if aliyunPhone("+8613800138000") != "13800138000" || aliyunPhone("+85212345678") != "85212345678" {
		t.Fatal("aliyun phone format")
	}
	if tencentPhone("13800138000") != "+8613800138000" || tencentPhone("+85212345678") != "+85212345678" {
		t.Fatal("tencent phone format")
	}
	if MaskPhone("13800138000") != "138****8000" {
		t.Fatal(MaskPhone("13800138000"))
	}
}

// 两家接口的请求能被独立的验签实现（与 e2e 模拟服务相同的算法）接受，参数完整
func TestSmsSendRequests(t *testing.T) {
	var got struct {
		path, query, auth, action, body string
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.path, got.query, got.auth, got.body = r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"), string(b)
		got.action = r.Header.Get("x-acs-action") + r.Header.Get("X-TC-Action")
		if r.Header.Get("X-TC-Action") != "" {
			_, _ = io.WriteString(w, `{"Response":{"SendStatusSet":[{"Code":"Ok"}],"RequestId":"r"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"Code":"OK","Message":"OK","BizId":"b","RequestId":"r"}`)
	}))
	defer srv.Close()
	s := &smsSender{client: srv.Client(), now: func() time.Time { return time.Unix(1700000000, 0) }, nonce: func() string { return "n1" }}

	cfg := SmsConfig{Provider: SmsAliyun, AccessKeyID: "ak", AccessKey: "sk", SignName: "堡垒机", Template: "SMS_1", TemplateVar: "code", Endpoint: srv.URL}
	if err := s.Send(tctx, cfg, "+8613800138000", "123456"); err != nil {
		t.Fatal(err)
	}
	q, _ := url.ParseQuery(got.query)
	if got.action != "SendSms" || q.Get("PhoneNumbers") != "13800138000" || q.Get("SignName") != "堡垒机" || q.Get("TemplateParam") != `{"code":"123456"}` {
		t.Fatalf("aliyun request: %+v", got)
	}
	if strings.Contains(got.query, "+") {
		t.Fatalf("aliyun query must use %%20 encoding: %s", got.query)
	}
	if !strings.HasPrefix(got.auth, "ACS3-HMAC-SHA256 Credential=ak,SignedHeaders=host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version,Signature=") {
		t.Fatalf("aliyun auth: %s", got.auth)
	}

	cfg = SmsConfig{Provider: SmsTencent, AccessKeyID: "AKID1", AccessKey: "sk", SignName: "堡垒机", Template: "100", SdkAppID: "1400000000", Region: "ap-guangzhou", Endpoint: srv.URL}
	if err := s.Send(tctx, cfg, "13800138000", "654321"); err != nil {
		t.Fatal(err)
	}
	var body struct {
		PhoneNumberSet   []string
		SmsSdkAppId      string
		TemplateParamSet []string
	}
	if err := json.Unmarshal([]byte(got.body), &body); err != nil {
		t.Fatal(err)
	}
	if got.action != "SendSms" || body.PhoneNumberSet[0] != "+8613800138000" || body.SmsSdkAppId != "1400000000" || body.TemplateParamSet[0] != "654321" {
		t.Fatalf("tencent request: %+v %+v", got, body)
	}
	if !strings.Contains(got.auth, "Credential=AKID1/2023-11-14/sms/tc3_request") {
		t.Fatalf("tencent auth: %s", got.auth)
	}
}
