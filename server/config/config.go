// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package config

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"next-terminal/server/release"
	"next-terminal/server/utils"

	"github.com/mitchellh/go-homedir"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var GlobalCfg *Config

type Config struct {
	Debug              bool
	Demo               bool
	Container          bool
	DB                 string
	Server             *Server
	Mysql              *Mysql
	Sqlite             *Sqlite
	ResetPassword      string
	ResetTotp          string
	EncryptionKey      string
	EncryptionPassword []byte
	EncryptionKeyFile  string
	NewEncryptionKey   string
	Guacd              *Guacd
	Sshd               *Sshd
	License            *License
	Update             *Update
	DbProxy            *DbProxy
}

// DbProxy 数据库代理：原生客户端（mysql、psql、redis-cli、DBeaver 等）经堡垒机连接数据库资产。
// 各协议的监听地址为空时不开启；Host 是展示给用户的连接地址（为空时用浏览器访问的主机名）。
// Cert、Key 配置后，客户端可以用 TLS 连接代理；RequireTLS 为 true 时拒绝明文连接。
type DbProxy struct {
	Host       string
	MySQL      string
	PostgreSQL string
	Redis      string
	Cert       string
	Key        string
	RequireTLS bool
}

// License 授权服务器地址。只是地址，不是信任根：授权签名都用内置公钥在本地校验。
type License struct {
	Server string
}

// Update 在线更新。URL 是签名的 latest.json 地址，为空时不做任何在线检查（内网隔离环境）；
// UpdaterDir 是与宿主机升级助手共享的目录（官方 Docker 安装包里是 /usr/local/next-terminal/updater），为空时不提供一键升级。
type Update struct {
	URL        string
	UpdaterDir string
}

type Mysql struct {
	Hostname string
	Port     int
	Username string
	Password string
	Database string
}

type Sqlite struct {
	File string
}

type Server struct {
	Addr string
	Cert string
	Key  string
	// TrustedProxies 可信反向代理地址（CIDR 或 IP）。只有来自这些地址的请求才会读取 X-Forwarded-For。
	TrustedProxies []string
	// CorsOrigins 允许跨域访问的来源，默认为空（仅同源）。"*" 只对普通接口生效，WebSocket 只接受逐个列出的来源。
	CorsOrigins []string
	// HSTS 经 HTTPS 访问（直接或经可信代理）时发送 Strict-Transport-Security，默认开启
	HSTS bool
}

type Guacd struct {
	Hostname  string
	Port      int
	Recording string
	Drive     string
}

type Sshd struct {
	Enable         bool
	Addr           string
	Key            string
	AuthorizedKeys string
	// 原生客户端连接用的对外地址与端口（容器端口映射、NAT 后与监听地址不同时配置）；主机为空时用浏览器访问的主机名
	PublicHost string
	PublicPort int
}

// bindEnv 环境变量覆盖配置：server.addr 对应 SERVER_ADDR。
// 替换规则不处理连字符，docker-compose.yml 用到的 SERVER_TRUSTED_PROXIES 要单独绑定。不统一替换连字符：
// 已有部署里原本不起作用的 ENCRYPTION_KEY 等变量会突然生效，已加密的数据将无法解密
func bindEnv(v *viper.Viper) {
	v.AutomaticEnv()
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	_ = v.BindEnv("server.trusted-proxies", "SERVER_TRUSTED_PROXIES")
}

func SetupConfig() (*Config, error) {

	viper.SetConfigName("config")
	viper.SetConfigType("yml")
	viper.AddConfigPath("/etc/next-terminal/")
	viper.AddConfigPath("$HOME/.next-terminal")
	viper.AddConfigPath(".")
	bindEnv(viper.GetViper())

	pflag.String("db", "sqlite", "db mode")
	pflag.String("sqlite.file", path.Join("/usr/local/next-terminal/data", "sqlite", "next-terminal.db"), "sqlite db file")
	pflag.String("mysql.hostname", "127.0.0.1", "mysql hostname")
	pflag.Int("mysql.port", 3306, "mysql port")
	pflag.String("mysql.username", "mysql", "mysql username")
	pflag.String("mysql.password", "mysql", "mysql password")
	pflag.String("mysql.database", "next-terminal", "mysql database")

	pflag.String("server.addr", "", "server listen addr")
	pflag.String("server.cert", "", "tls cert file")
	pflag.String("server.key", "", "tls key file")
	pflag.StringSlice("server.trusted-proxies", nil, "trusted reverse proxy CIDRs, X-Forwarded-For is only honored from these")
	pflag.StringSlice("server.cors-origins", nil, "allowed CORS origins, empty means same-origin only")
	pflag.Bool("server.hsts", true, "send Strict-Transport-Security on HTTPS requests (direct TLS or via a trusted proxy)")
	pflag.String("reset-totp", "", "")
	pflag.String("reset-password", "", "")
	pflag.String("encryption-key", "", "")
	pflag.String("new-encryption-key", "", "")
	pflag.String("encryption-key-file", "data/.encryption-key", "file that stores the generated encryption key when encryption-key is not set")

	pflag.String("guacd.hostname", "127.0.0.1", "")
	pflag.Int("guacd.port", 4822, "")
	pflag.String("guacd.recording", "/usr/local/next-terminal/data/recording", "")
	pflag.String("guacd.drive", "/usr/local/next-terminal/data/drive", "")

	pflag.String("license.server", "https://license.reallysec.com", "license server base URL")
	pflag.String("update.url", release.DefaultUpdateURL, "signed release manifest (latest.json) URL, empty disables online update checks (the default in the community edition)")
	pflag.String("updater.dir", "", "directory shared with the host upgrade helper (bastion-updater), empty disables one-click upgrade")

	pflag.String("dbproxy.host", "", "database proxy address shown to users, empty means the host the browser uses")
	pflag.String("dbproxy.mysql", "", "database proxy listen addr for MySQL clients, empty disables")
	pflag.String("dbproxy.postgresql", "", "database proxy listen addr for PostgreSQL clients, empty disables")
	pflag.String("dbproxy.redis", "", "database proxy listen addr for Redis clients, empty disables")
	pflag.String("dbproxy.cert", "", "database proxy tls cert file (optional)")
	pflag.String("dbproxy.key", "", "database proxy tls key file (optional)")

	pflag.Bool("sshd.enable", false, "true or false")
	pflag.String("sshd.addr", "", "sshd server listen addr")
	pflag.String("sshd.key", "~/.ssh/id_rsa", "sshd public key filepath")
	pflag.String("sshd.authorized-keys", "", "deprecated: users add SSH public keys in their profile; optional legacy authorized_keys file whose key comment must equal the username")
	pflag.String("sshd.public.host", "", "host shown to users for native SSH/SFTP clients, empty uses the host of the web console")
	pflag.Int("sshd.public.port", 0, "port shown to users for native SSH/SFTP clients, 0 uses the port of sshd.addr")

	pflag.Parse()
	if err := viper.BindPFlags(pflag.CommandLine); err != nil {
		return nil, err
	}
	_ = viper.ReadInConfig()

	sshdKey, err := homedir.Expand(viper.GetString("sshd.key"))
	if err != nil {
		return nil, err
	}

	guacdRecording, err := homedir.Expand(viper.GetString("guacd.recording"))
	if err != nil {
		return nil, err
	}

	guacdDrive, err := homedir.Expand(viper.GetString("guacd.drive"))
	if err != nil {
		return nil, err
	}

	var config = &Config{
		DB: viper.GetString("db"),
		Mysql: &Mysql{
			Hostname: viper.GetString("mysql.hostname"),
			Port:     viper.GetInt("mysql.port"),
			Username: viper.GetString("mysql.username"),
			Password: viper.GetString("mysql.password"),
			Database: viper.GetString("mysql.database"),
		},
		Sqlite: &Sqlite{
			File: viper.GetString("sqlite.file"),
		},
		Server: &Server{
			Addr:           viper.GetString("server.addr"),
			Cert:           viper.GetString("server.cert"),
			Key:            viper.GetString("server.key"),
			TrustedProxies: viper.GetStringSlice("server.trusted-proxies"),
			CorsOrigins:    viper.GetStringSlice("server.cors-origins"),
			HSTS:           viper.GetBool("server.hsts"),
		},
		ResetPassword:     viper.GetString("reset-password"),
		ResetTotp:         viper.GetString("reset-totp"),
		Debug:             viper.GetBool("debug"),
		Demo:              viper.GetBool("demo"),
		Container:         viper.GetBool("container"),
		EncryptionKey:     viper.GetString("encryption-key"),
		NewEncryptionKey:  viper.GetString("new-encryption-key"),
		EncryptionKeyFile: viper.GetString("encryption-key-file"),
		Guacd: &Guacd{
			Hostname:  viper.GetString("guacd.hostname"),
			Port:      viper.GetInt("guacd.port"),
			Recording: guacdRecording,
			Drive:     guacdDrive,
		},
		Sshd: &Sshd{
			Enable:         viper.GetBool("sshd.enable"),
			Addr:           viper.GetString("sshd.addr"),
			Key:            sshdKey,
			AuthorizedKeys: viper.GetString("sshd.authorized-keys"),
			PublicHost:     viper.GetString("sshd.public.host"),
			PublicPort:     viper.GetInt("sshd.public.port"),
		},
		License: &License{
			Server: strings.TrimRight(viper.GetString("license.server"), "/"),
		},
		Update: &Update{
			URL:        updateURL(),
			UpdaterDir: strings.TrimSpace(viper.GetString("updater.dir")),
		},
		DbProxy: &DbProxy{
			Host:       strings.TrimSpace(viper.GetString("dbproxy.host")),
			MySQL:      strings.TrimSpace(viper.GetString("dbproxy.mysql")),
			PostgreSQL: strings.TrimSpace(viper.GetString("dbproxy.postgresql")),
			Redis:      strings.TrimSpace(viper.GetString("dbproxy.redis")),
			Cert:       viper.GetString("dbproxy.cert"),
			Key:        viper.GetString("dbproxy.key"),
			RequireTLS: viper.GetBool("dbproxy.requiretls"),
		},
	}

	// 未显式配置 encryption-key 时，由 service.ResolveEncryptionKey 在数据库就绪后从密钥文件读取或生成
	if config.EncryptionKey != "" {
		config.EncryptionPassword = DeriveEncryptionPassword(config.EncryptionKey)
	}

	// go test 时包级 init 也会走到这里：把数据目录放到系统临时目录，避免在磁盘根目录下创建 /usr/local/...
	if testing.Testing() {
		base := filepath.Join(os.TempDir(), "jump-test")
		config.Guacd.Recording = filepath.Join(base, "recording")
		config.Guacd.Drive = filepath.Join(base, "drive")
		config.Sqlite.File = filepath.Join(base, "sqlite", "test.db")
		config.EncryptionKeyFile = filepath.Join(base, ".encryption-key")
	}

	// 自动创建数据存放目录
	if err := utils.MkdirP(config.Guacd.Recording); err != nil {
		panic(fmt.Sprintf("创建文件夹 %v 失败: %v", config.Guacd.Recording, err.Error()))
	}
	if err := utils.MkdirP(config.Guacd.Drive); err != nil {
		panic(fmt.Sprintf("创建文件夹 %v 失败: %v", config.Guacd.Drive, err.Error()))
	}
	if config.DB == "sqlite" {
		sqliteDir := filepath.Dir(config.Sqlite.File)
		sqliteDir, err := homedir.Expand(sqliteDir)
		if err != nil {
			return nil, err
		}
		if err := utils.MkdirP(sqliteDir); err != nil {
			panic(fmt.Sprintf("创建文件夹 %v 失败: %v", sqliteDir, err.Error()))
		}
	}

	if config.Sshd.Enable && !utils.FileExists(sshdKey) {
		fmt.Printf("检测到本地RSA私钥文件不存在: %v \n", sshdKey)
		sshdKeyDir := filepath.Dir(sshdKey)
		if !utils.FileExists(sshdKeyDir) {
			if err := utils.MkdirP(sshdKeyDir); err != nil {
				panic(fmt.Sprintf("创建文件夹 %v 失败: %v", sshdKeyDir, err.Error()))
			}
		}

		// 自动创建 ID_RSA 密钥
		privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		//使用X509规范,对公钥私钥进行格式化
		x509PrivateKey := x509.MarshalPKCS1PrivateKey(privateKey)
		block := pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509PrivateKey,
		}
		// 私钥只允许本进程用户读写（原实现 os.Create 按 umask 生成 0644，宿主机上任何用户都能复制）
		privateKeyFile, err := os.OpenFile(sshdKey, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
		if err != nil {
			panic(err)
		}
		if err := pem.Encode(privateKeyFile, &block); err != nil {
			panic(err)
		}
		_ = privateKeyFile.Close()
		fmt.Printf("自动创建RSA私钥文件成功: %v \n", sshdKey)
	} else if config.Sshd.Enable {
		// 旧版本生成的私钥是 0644
		_ = os.Chmod(sshdKey, 0600)
	}

	return config, nil
}

func init() {
	var err error
	GlobalCfg, err = SetupConfig()
	if err != nil {
		panic(err)
	}
}

// DeriveEncryptionPassword 由加密口令派生实际使用的密钥（与历史版本保持一致，保证旧数据可解密）。
func DeriveEncryptionPassword(key string) []byte {
	return []byte(fmt.Sprintf("%x", md5.Sum([]byte(key))))
}

// LegacyDefaultEncryptionKey 历史版本未配置密钥时使用的默认口令，仅用于兼容旧数据。
const LegacyDefaultEncryptionKey = "next-terminal"

// updateURL 读取在线更新地址。viper 把空环境变量当作未设置（会回落到默认地址），
// 而 UPDATE_URL= 是内网客户关闭在线检查的方式，所以这里单独判断。
func updateURL() string {
	if v, ok := os.LookupEnv("UPDATE_URL"); ok {
		return strings.TrimSpace(v)
	}
	return strings.TrimSpace(viper.GetString("update.url"))
}
