// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// 依赖升级（viper 的 YAML/TOML 解析、pflag）后，按 SetupConfig 的方式读取配置仍然正确：
// YAML 嵌套键、整数、列表、布尔，命令行参数的默认值，环境变量覆盖；配置类型固定为 yml，同名的 config.toml 不影响结果
func TestConfigLoading(t *testing.T) {
	dir := t.TempDir()
	yml := `db: mysql
mysql:
  hostname: db.internal
  port: 3307
server:
  addr: 0.0.0.0:8088
  trusted-proxies:
    - 10.0.0.0/8
    - 192.168.1.1
sshd:
  enable: true
`
	if err := os.WriteFile(filepath.Join(dir, "config.yml"), []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "config.toml"), []byte("db = \"sqlite\"\n[mysql]\nport = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	v := viper.New()
	v.SetConfigName("config")
	v.SetConfigType("yml")
	v.AddConfigPath(dir)
	v.AddConfigPath(other)
	bindEnv(v)
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.String("mysql.username", "mysql", "")
	flags.String("guacd.hostname", "127.0.0.1", "")
	flags.StringSlice("server.cors-origins", nil, "")
	if err := flags.Parse(nil); err != nil {
		t.Fatal(err)
	}
	if err := v.BindPFlags(flags); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GUACD_HOSTNAME", "guacd.internal")
	if err := v.ReadInConfig(); err != nil {
		t.Fatal(err)
	}

	if got := v.ConfigFileUsed(); filepath.Base(got) != "config.yml" {
		t.Fatalf("config file %q", got)
	}
	if v.GetString("db") != "mysql" || v.GetString("mysql.hostname") != "db.internal" || v.GetInt("mysql.port") != 3307 {
		t.Fatalf("yaml values: db=%q host=%q port=%d", v.GetString("db"), v.GetString("mysql.hostname"), v.GetInt("mysql.port"))
	}
	if p := v.GetStringSlice("server.trusted-proxies"); len(p) != 2 || p[1] != "192.168.1.1" {
		t.Fatalf("list %v", p)
	}
	if !v.GetBool("sshd.enable") || v.GetString("server.addr") != "0.0.0.0:8088" {
		t.Fatal("bool / string values")
	}
	if v.GetString("mysql.username") != "mysql" || len(v.GetStringSlice("server.cors-origins")) != 0 {
		t.Fatal("flag defaults")
	}
	if v.GetString("guacd.hostname") != "guacd.internal" {
		t.Fatalf("env override %q", v.GetString("guacd.hostname"))
	}
}

// 测试进程里的全局配置已按 SetupConfig 加载
func TestGlobalConfigLoaded(t *testing.T) {
	if GlobalCfg == nil || GlobalCfg.Guacd == nil || GlobalCfg.Server == nil || GlobalCfg.Guacd.Port != 4822 || GlobalCfg.DB == "" {
		t.Fatalf("global config %+v", GlobalCfg)
	}
}

// deploy/docker-compose.yml 用 SERVER_TRUSTED_PROXIES 传入可信代理，多个用空格分隔
func TestTrustedProxiesEnv(t *testing.T) {
	v := viper.New()
	bindEnv(v)
	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.StringSlice("server.trusted-proxies", nil, "")
	if err := v.BindPFlags(flags); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SERVER_TRUSTED_PROXIES", "")
	if got := v.GetStringSlice("server.trusted-proxies"); len(got) != 0 {
		t.Fatalf("empty env gave %v", got)
	}
	t.Setenv("SERVER_TRUSTED_PROXIES", "192.0.2.10 10.0.0.0/8")
	if got := v.GetStringSlice("server.trusted-proxies"); len(got) != 2 || got[0] != "192.0.2.10" || got[1] != "10.0.0.0/8" {
		t.Fatalf("got %v", got)
	}
}

func TestParseTrustedProxies(t *testing.T) {
	nets, invalid := ParseTrustedProxies([]string{" 10.0.0.0/8 ", "192.0.2.1", "2001:db8::1", "", "nope"})
	if len(nets) != 3 || len(invalid) != 1 || invalid[0] != "nope/32" {
		t.Fatalf("nets=%v invalid=%v", nets, invalid)
	}
	if nets[1].String() != "192.0.2.1/32" || nets[2].String() != "2001:db8::1/128" {
		t.Fatalf("single addresses: %v %v", nets[1], nets[2])
	}
}
