package config

import (
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"
)

func TestParseMySQLURLWithAtInPassword(t *testing.T) {
	dsn, err := ParseMySQLURL("mysql://delbertbeta:p@ss!word@127.0.0.1/sso_staging")
	if err != nil {
		t.Fatalf("ParseMySQLURL error: %v", err)
	}
	cfg, err := mysqldriver.ParseDSN(dsn)
	if err != nil {
		t.Fatalf("ParseDSN error: %v", err)
	}
	if cfg.User != "delbertbeta" || cfg.Passwd != "p@ss!word" || cfg.Addr != "127.0.0.1:3306" || cfg.DBName != "sso_staging" || !cfg.ParseTime {
		t.Fatalf("unexpected parsed MySQL config: %+v", cfg)
	}
}

func TestParseRedisURLWithAtInPassword(t *testing.T) {
	opts, err := ParseRedisURL("redis://default:p@ss!word@skyline.delbertbeta.life:6380/1")
	if err != nil {
		t.Fatalf("ParseRedisURL error: %v", err)
	}
	if opts.Username != "default" || opts.Password != "p@ss!word" || opts.Addr != "skyline.delbertbeta.life:6380" || opts.DB != 1 {
		t.Fatalf("unexpected parsed Redis opts: %+v", opts)
	}
}

func TestExtractRootDomain(t *testing.T) {
	got, err := extractRootDomain("sso.example.com")
	if err != nil || got != "example.com" {
		t.Fatalf("got %q, err=%v", got, err)
	}
	got, err = extractRootDomain("sso-dev.delbertbeta.life")
	if err != nil || got != "delbertbeta.life" {
		t.Fatalf("got %q, err=%v", got, err)
	}
}

func TestEnvOrDefault(t *testing.T) {
	t.Setenv("SESSION_COOKIE_KEY", "custom-sso-cookie")
	if got := envOrDefault("SESSION_COOKIE_KEY", "delbertbeta-s-sso"); got != "custom-sso-cookie" {
		t.Fatalf("got %q", got)
	}
}
