package cprecovery

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
)

// connection is the parsed, non-printable identity of one PostgreSQL URL.
// Credentials reach child tools only through their environment.
type connection struct {
	host, port, user, password, database string
	sslmode, sslrootcert, searchPath     string
}

var allowedQuery = map[string]bool{"sslmode": true, "sslrootcert": true, "search_path": true, "connect_timeout": true, "application_name": true, "host": true}

// parseConnection accepts only a single-host postgres:// URL with a bounded set
// of parameters, so the same identity reaches pgx and the libpq tools.
func parseConnection(raw string) (connection, error) {
	var c connection
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Opaque != "" || u.Fragment != "" || u.User == nil {
		return c, errors.New("database URL must be a postgres:// URL with explicit user")
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return c, errors.New("invalid database URL parameters")
	}
	for k, v := range q {
		if !allowedQuery[k] || len(v) != 1 {
			return c, errors.New("unsupported database URL parameter")
		}
	}
	c.host, c.port = u.Hostname(), u.Port()
	if h := q.Get("host"); h != "" {
		if c.host != "" || !filepath.IsAbs(h) {
			return c, errors.New("socket host must be one absolute directory")
		}
		c.host = h
	}
	if c.host == "" || strings.Contains(c.host, ",") || (q.Has("host") && q.Get("host") == "") {
		return c, errors.New("exactly one database host required")
	}
	if c.port == "" {
		c.port = "5432"
	}
	if n, e := strconv.Atoi(c.port); e != nil || n < 1 || n > 65535 {
		return c, errors.New("invalid database port")
	}
	c.user = u.User.Username()
	c.password, _ = u.User.Password()
	c.database = strings.TrimPrefix(u.Path, "/")
	// pg_restore expands --dbname as libpq connection parameters if
	// the decoded name contains an equals sign.
	if c.user == "" || c.database == "" || strings.ContainsAny(c.database, "/=") {
		return c, errors.New("database URL requires user and database name")
	}
	c.sslmode, c.sslrootcert, c.searchPath = q.Get("sslmode"), q.Get("sslrootcert"), q.Get("search_path")
	switch c.sslmode {
	case "", "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
	default:
		return c, errors.New("invalid sslmode")
	}
	return c, nil
}

func (c connection) environment() []string {
	env := []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "PGHOST=" + c.host, "PGPORT=" + c.port, "PGUSER=" + c.user, "PGDATABASE=" + c.database,
		"PGCONNECT_TIMEOUT=10", "PGPASSFILE=/dev/null", "PGSERVICEFILE=/dev/null", "PGAPPNAME=shapebox-recovery",
		"PGOPTIONS=-c standard_conforming_strings=on"}
	if c.password != "" {
		env = append(env, "PGPASSWORD="+c.password)
	}
	if c.sslmode != "" {
		env = append(env, "PGSSLMODE="+c.sslmode)
	}
	if c.sslrootcert != "" {
		env = append(env, "PGSSLROOTCERT="+c.sslrootcert)
	}
	return env
}

// tools holds verified absolute PostgreSQL client tool paths.
type tools struct{ dump, restore string }

func locateTools(dir string) (tools, error) {
	var t tools
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return t, errors.New("PostgreSQL tool directory must be clean and absolute")
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return t, errors.New("PostgreSQL tool directory must be its real path")
	}
	if err = trustedPath(dir, true); err != nil {
		return t, err
	}
	for name, dst := range map[string]*string{"pg_dump": &t.dump, "pg_restore": &t.restore} {
		p := filepath.Join(dir, name)
		if err = trustedPath(p, false); err != nil {
			return t, err
		}
		*dst = p
	}
	return t, nil
}

func trustedPath(path string, dir bool) error {
	st, err := os.Lstat(path)
	if err != nil {
		return errors.New("PostgreSQL tool unavailable")
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || (sys.Uid != 0 && sys.Uid != uint32(os.Geteuid())) || st.Mode().Perm()&0o022 != 0 || (dir && !st.IsDir()) || (!dir && (!st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0)) {
		return errors.New("PostgreSQL tool path is not trusted")
	}
	return nil
}

var versionPattern = regexp.MustCompile(`^(pg_dump|pg_restore) \(PostgreSQL\) [0-9][0-9A-Za-z.()+~: _-]{0,96}$`)

func toolVersion(ctx context.Context, path string) (string, error) {
	out, _, err := runTool(ctx, path, []string{"--version"}, nil, 10*time.Second)
	v := strings.TrimSpace(string(out))
	if err != nil || !versionPattern.MatchString(v) {
		return "", errors.New("PostgreSQL tool version unavailable")
	}
	return v, nil
}

// runTool executes a PostgreSQL client with a fixed environment. stdout and
// stderr are bounded; stderr is returned only for protected diagnostics.
func runTool(ctx context.Context, path string, args, env []string, timeout time.Duration) ([]byte, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	if env == nil {
		env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C"}
	}
	cmd.Env = env
	var stdout, stderr boundedBuffer
	stdout.limit, stderr.limit = 1<<20, 64<<10
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	if err == nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	return stdout.Bytes(), stderr.Bytes(), err
}

type boundedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if room := b.limit - b.Len(); room > 0 {
		if len(p) > room {
			b.Buffer.Write(p[:room])
		} else {
			b.Buffer.Write(p)
		}
	}
	return len(p), nil
}

// recoveryConfig checks the actual driver settings before opening a pool.
// pgx reads ambient PostgreSQL settings, while the tool environment is
// built only from the URL. A preflight on another endpoint is unsafe.
func recoveryConfig(dsn string) (*pgx.ConnConfig, connection, error) {
	c, err := parseConnection(dsn)
	if err != nil {
		return nil, connection{}, err
	}
	cfg, err := pgx.ParseConfig(strings.TrimSpace(dsn))
	if err != nil {
		return nil, connection{}, errors.New("invalid database URL")
	}
	if !c.matchesConfig(cfg) {
		return nil, connection{}, errors.New("database connection settings differ from recovery target")
	}
	return cfg, c, nil
}

func (c connection) matchesConfig(cfg *pgx.ConnConfig) bool {
	port, err := strconv.ParseUint(c.port, 10, 16)
	if err != nil || cfg.Host != c.host || cfg.Port != uint16(port) || cfg.User != c.user || cfg.Database != c.database {
		return false
	}
	// A TLS fallback may change transport only.
	for _, f := range cfg.Fallbacks {
		if f == nil || f.Host != c.host || f.Port != uint16(port) {
			return false
		}
	}
	return true
}
