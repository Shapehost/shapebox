package cprecovery

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestRecoveryConnectionIdentity(t *testing.T) {
	t.Setenv("PGPORT", "5544")
	t.Setenv("PGSERVICE", "")
	const dsn = "postgres://app:private-fixture@db.invalid"
	for name, raw := range map[string]string{
		"ambient_port":    dsn + "/cp?sslmode=disable",
		"socket_port":     "postgres://app:private-fixture@/cp?host=/var/run/postgresql",
		"socket_list":     "postgres://app:private-fixture@/cp?host=/one%2C/two",
		"empty_host":      dsn + ":5544/cp?host=",
		"connection_name": dsn + ":5544/dbname%3Dother",
	} {
		t.Run(name, func(t *testing.T) {
			db, _, err := openDatabase(raw)
			if db != nil {
				db.Close()
				t.Fatal("opened an ambiguous recovery target")
			}
			if err == nil || strings.Contains(err.Error(), "private-fixture") {
				t.Fatal("expected redacted refusal")
			}
		})
	}
	cfg, c, err := recoveryConfig(dsn + ":5432/cp?sslmode=disable")
	if err != nil || cfg.Port != 5432 || c.port != "5432" {
		t.Fatal("explicit port", err)
	}
	f := &pgconn.FallbackConfig{Host: cfg.Host, Port: cfg.Port}
	cfg.Fallbacks = []*pgconn.FallbackConfig{f}
	if !c.matchesConfig(cfg) {
		t.Fatal("same endpoint fallback refused")
	}
	f.Port++
	if c.matchesConfig(cfg) {
		t.Fatal("fallback port drift")
	}
	f.Port = cfg.Port
	f.Host = "other.invalid"
	if c.matchesConfig(cfg) {
		t.Fatal("fallback host drift")
	}
	t.Setenv("PGPORT", "")
	cfg, c, err = recoveryConfig("postgres://app:private-fixture@/cp?host=/var/run/postgresql")
	if err != nil || cfg.Host != "/var/run/postgresql" || cfg.Port != 5432 || !c.matchesConfig(cfg) {
		t.Fatal("socket", err)
	}
}
