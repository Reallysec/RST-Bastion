// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"next-terminal/server/repository"
	"strings"
	"testing"
	"time"
)

func TestWebhookRequests(t *testing.T) {
	now := time.Unix(1700000000, 0)
	m := Message{Event: EventCommandAlert, Title: "命令告警", Content: "alice 在 web 上执行：cat", Link: "/audit/command-logs", Data: map[string]interface{}{"k": "v"}}

	req, err := buildWebhookRequest("generic", "https://hook.example/x", "s3cret", m, now)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(req.Body)
	var got map[string]interface{}
	if err := json.Unmarshal(body, &got); err != nil || got["event"] != EventCommandAlert || got["title"] == "" {
		t.Fatalf("generic body = %s %v", body, err)
	}
	mac := hmac.New(sha256.New, []byte("s3cret"))
	mac.Write([]byte("1700000000."))
	mac.Write(body)
	if req.Header.Get("X-Bastion-Timestamp") != "1700000000" || req.Header.Get("X-Bastion-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
		t.Fatalf("generic signature headers = %v", req.Header)
	}

	req, _ = buildWebhookRequest("dingtalk", "https://oapi.dingtalk.com/robot/send?access_token=t", "SEC1", m, now)
	q := req.URL.Query()
	mac = hmac.New(sha256.New, []byte("SEC1"))
	mac.Write([]byte("1700000000000\nSEC1"))
	if q.Get("access_token") != "t" || q.Get("timestamp") != "1700000000000" || q.Get("sign") != base64.StdEncoding.EncodeToString(mac.Sum(nil)) {
		t.Fatalf("dingtalk query = %v", q)
	}

	req, _ = buildWebhookRequest("feishu", "https://open.feishu.cn/open-apis/bot/v2/hook/x", "SEC2", m, now)
	body, _ = io.ReadAll(req.Body)
	got = map[string]interface{}{}
	_ = json.Unmarshal(body, &got)
	mac = hmac.New(sha256.New, []byte("1700000000\nSEC2"))
	if got["msg_type"] != "text" || got["timestamp"] != "1700000000" || got["sign"] != base64.StdEncoding.EncodeToString(mac.Sum(nil)) {
		t.Fatalf("feishu body = %s", body)
	}

	req, _ = buildWebhookRequest("wecom", "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k", "", m, now)
	body, _ = io.ReadAll(req.Body)
	if !strings.Contains(string(body), `"msgtype":"text"`) || req.Header.Get("X-Bastion-Signature") != "" {
		t.Fatalf("wecom body = %s", body)
	}

	if _, err := buildWebhookRequest("generic", "file:///etc/passwd", "", m, now); err == nil {
		t.Fatal("non-http webhook accepted")
	}
}

func TestNotificationChannelsDefaultInApp(t *testing.T) {
	if ch := NotificationService.Channels("never-configured-event"); len(ch) != 1 || ch[0] != ChannelInApp {
		t.Fatalf("default channels = %v", ch)
	}
	key := PropNotifyPrefix + "test-event"
	if err := PropertyService.Update(map[string]interface{}{key: "email,webhook,bogus"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.PropertyRepository.DeleteByName(tctx, key) })
	if ch := NotificationService.Channels("test-event"); len(ch) != 2 || ch[0] != ChannelEmail {
		t.Fatalf("configured channels = %v", ch)
	}
}
