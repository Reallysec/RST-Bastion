// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"next-terminal/server/common/guacamole"
	"next-terminal/server/config"
	"next-terminal/server/env"
	"next-terminal/server/i18n"
	"next-terminal/server/model"
	"next-terminal/server/repository"
	"next-terminal/server/utils"

	"gorm.io/gorm"
)

var PropertyService = new(propertyService)

type propertyService struct {
	baseService
}

var deprecatedPropertyNames = []string{
	guacamole.EnableDrive,
	guacamole.DrivePath,
	guacamole.DriveName,
	guacamole.DisableGlyphCaching,
	guacamole.CreateRecordingPath,
}

var defaultProperties = map[string]string{
	guacamole.EnableRecording:          "true",
	guacamole.FontName:                 "DejaVu Sans Mono",
	guacamole.FontSize:                 "12",
	guacamole.ColorScheme:              "gray-black",
	guacamole.EnableWallpaper:          "true",
	guacamole.EnableTheming:            "true",
	guacamole.EnableFontSmoothing:      "true",
	guacamole.EnableFullWindowDrag:     "true",
	guacamole.EnableDesktopComposition: "true",
	guacamole.EnableMenuAnimations:     "true",
	guacamole.DisableBitmapCaching:     "false",
	guacamole.DisableOffscreenCaching:  "false",
	"cron-log-saved-limit":             "360",
	"login-log-saved-limit":            "360",
	"session-saved-limit":              "360",
	"user-default-storage-size":        "5120",
	// 会话安全：空闲超时、最长会话时长（分钟，0 表示不限），水印
	"session-idle-timeout": "0",
	"session-max-duration": "0",
	"enable-watermark":     "false",
	// 密码策略：最短长度、至少包含的字符类别数（大写、小写、数字、符号，1-4）、有效期（天，0 不过期）、
	// 不得与最近几次密码相同（0 不检查）、新建或被管理员重置后首次登录必须改密
	"password-min-length":   "8",
	"password-char-classes": "1",
	"password-expire-days":  "0",
	"password-history":      "0",
	"password-force-change": "false",
	// 登录失败锁定：同一来源连续失败次数与锁定时长（分钟）
	"login-lock-count":   "5",
	"login-lock-minutes": "5",
	// 系统语言（zh / en）：内置 SSH 菜单、邮件、终端拦截提示等服务端输出的文字
	i18n.Property: "zh",
	// LDAP / OIDC 登录：首次登录自动创建账号默认开启
	PropLdapJIT: "true",
	PropOidcJIT: "true",
}

func (service propertyService) InitProperties() error {
	propertyMap := repository.PropertyRepository.FindAllMap(context.TODO())

	for name, value := range defaultProperties {
		if err := service.CreateIfAbsent(propertyMap, name, value); err != nil {
			return err
		}
	}

	for name, value := range auditRetentionDefaults(propertyMap) {
		if err := service.CreateIfAbsent(propertyMap, name, value); err != nil {
			return err
		}
	}

	i18n.SetLang(repository.PropertyRepository.FindAllMap(context.TODO())[i18n.Property])
	return nil
}

func (service propertyService) CreateIfAbsent(propertyMap map[string]string, name, value string) error {
	if len(propertyMap[name]) == 0 {
		property := model.Property{
			Name:  name,
			Value: value,
		}
		return repository.PropertyRepository.Create(context.TODO(), &property)
	}
	return nil
}

func (service propertyService) DeleteDeprecatedProperty() error {
	propertyMap := repository.PropertyRepository.FindAllMap(context.TODO())
	for _, name := range deprecatedPropertyNames {
		if propertyMap[name] == "" {
			continue
		}
		if err := repository.PropertyRepository.DeleteByName(context.TODO(), name); err != nil {
			return err
		}
	}
	return nil
}

func (service propertyService) Update(item map[string]interface{}) error {
	if v, ok := item[i18n.Property]; ok && v != "zh" && v != "en" {
		return errors.New("系统语言只能是 zh 或 en")
	}
	err := env.GetDB().Transaction(func(tx *gorm.DB) error {
		c := service.TxContext(context.Background(), tx)
		for key := range item {
			value := fmt.Sprintf("%v", item[key])
			if value == "" {
				value = "-"
			}
			// LDAP 绑定密码、OIDC 客户端密钥与资产凭证一样加密入库
			if encryptedProperties[key] && value != "-" {
				enc, err := utils.EncryptString(value, config.GlobalCfg.EncryptionPassword)
				if err != nil {
					return err
				}
				value = enc
			}

			property := model.Property{
				Name:  key,
				Value: value,
			}

			_, err := repository.PropertyRepository.FindByName(c, key)
			if err != nil && errors.Is(err, gorm.ErrRecordNotFound) {
				if err := repository.PropertyRepository.Create(c, &property); err != nil {
					return err
				}
			} else {
				if err := repository.PropertyRepository.UpdateByName(c, &property, key); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err == nil {
		if v, ok := item[i18n.Property]; ok {
			i18n.SetLang(fmt.Sprintf("%v", v))
		}
		for k := range item {
			if strings.HasPrefix(k, propForwardPrefix) {
				AuditForwardService.Reload()
				break
			}
		}
	}
	return err
}

// Int 读取整数配置，缺失或格式错误时返回 def，并限制在 [min, max] 内。
func (service propertyService) Int(name string, def, min, max int) int {
	p, err := repository.PropertyRepository.FindByName(context.TODO(), name)
	if err != nil {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(p.Value))
	if err != nil {
		return def
	}
	if n < min {
		return min
	}
	if n > max {
		return max
	}
	return n
}

// Bool 读取布尔配置
func (service propertyService) Bool(name string) bool {
	p, err := repository.PropertyRepository.FindByName(context.TODO(), name)
	return err == nil && p.Value == "true"
}

// String 读取文本配置，未设置（缺失、空或 "-"）时返回 def
func (service propertyService) String(name, def string) string {
	p, err := repository.PropertyRepository.FindByName(context.TODO(), name)
	if err != nil {
		return def
	}
	v := strings.TrimSpace(p.Value)
	if v == "" || v == "-" {
		return def
	}
	return v
}

// encryptedProperties 加密存储的配置项：写入时加密，读取用 Secret；接口只返回是否已设置
var encryptedProperties = map[string]bool{PropLdapBindPassword: true, PropOidcClientSecret: true,
	// 通知 Webhook 的地址（带机器人令牌）和签名密钥
	PropNotifyWebhookURL: true, PropNotifyWebhookSecret: true}

var encryptedPropertyNames = []string{PropLdapBindPassword, PropOidcClientSecret, PropNotifyWebhookURL, PropNotifyWebhookSecret}

// registerEncryptedProperties 其他功能（国内平台登录、短信、RADIUS）的密钥在各自文件的 init 里登记
func registerEncryptedProperties(names ...string) {
	for _, n := range names {
		encryptedProperties[n] = true
		encryptedPropertyNames = append(encryptedPropertyNames, n)
	}
}

// EncryptedPropertyNames 加密存储的配置项名称
func EncryptedPropertyNames() []string {
	return append([]string(nil), encryptedPropertyNames...)
}

// Secret 读取并解密加密存储的配置项，未设置时返回空字符串
func (service propertyService) Secret(name string) (string, error) {
	v := service.String(name, "")
	if v == "" {
		return "", nil
	}
	return utils.DecryptString(v, config.GlobalCfg.EncryptionPassword)
}

// PropExternalURL 用户在浏览器中访问本系统的地址（如 https://bastion.example.com），用于生成单点登录回调地址等
const PropExternalURL = "external-url"

// ParseExternalURL 校验外部访问地址：必须是 http(s) 的绝对地址，不含查询和片段；返回去掉末尾斜杠的值
func ParseExternalURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "-" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", errors.New("外部访问地址必须是 http:// 或 https:// 开头的完整地址")
	}
	return strings.TrimRight(raw, "/"), nil
}

// ExternalURL 已设置的外部访问地址，未设置或无效时返回空
func (service propertyService) ExternalURL() string {
	v, err := ParseExternalURL(service.String(PropExternalURL, ""))
	if err != nil {
		return ""
	}
	return v
}
