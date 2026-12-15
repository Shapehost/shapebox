package rolesplittest

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestLoginURLReplacesAdministrativeSettings(t *testing.T) {
	f := fixtureNames()
	for _, key := range []string{"database", "dbname"} {
		dsn := "postgresql://admin:secret@/postgres?host=/tmp/socket&user=admin&password=secret&password=other&search_path=public&" + key + "=postgres"
		login := f.loginURL(dsn, f.RuntimeRole, "fixture")
		cfg, err := pgx.ParseConfig(login)
		if err != nil || cfg.Host != "/tmp/socket" || cfg.User != f.RuntimeRole || cfg.Password != "fixture" || cfg.Database != f.Database || cfg.RuntimeParams["search_path"] != f.Schema || strings.Contains(login, "secret") || strings.Contains(login, "other") {
			t.Fatal("incorrect login URL with", key)
		}
	}
}
