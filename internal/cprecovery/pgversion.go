package cprecovery

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// PostgreSQL client/server major-version rule. Each command compares the
// client tool it will run with the server it will run it against before
// anything is written, so a mismatch is a pre-flight refusal rather than a
// pg_restore failure part-way through a restore. Measured with PostgreSQL
// 16.16 and 17.12 (pgdg) against a 16.16 server:
//
//   - pg_dump dumps servers of its own or an older major, and refuses a newer
//     server itself. pg_dump 17 against a 16 server succeeds, but writes
//     archive format 1.16, which pg_restore 16 refuses ("unsupported version
//     (1.16) in file header").
//   - pg_restore 17 into a 16 server fails even with a pg_dump 16 archive: it
//     issues "SET transaction_timeout = 0", unknown to 16, and --exit-on-error
//     stops the restore.
//
// So backup needs pg_dump major >= server major; restore and verify-restore
// need pg_restore major == target server major and pg_restore major >= the
// major of the pg_dump that wrote the backup. A backup written by a newer
// pg_dump therefore restores only into a server of at least that major.

// VersionMismatchError is the typed refusal for an incompatible PostgreSQL
// client tool. It wraps ErrRefused and names both versions.
type VersionMismatchError struct {
	Stage string
	// Tool is "pg_dump" or "pg_restore"; ToolVersion its version number.
	Tool        string
	ToolVersion string
	ToolMajor   int
	// Against is "server" (the database the tool connects to) or "backup"
	// (the pg_dump that wrote the archive pg_restore must read).
	Against        string
	AgainstVersion string
	AgainstMajor   int
}

func (e *VersionMismatchError) Unwrap() error { return ErrRefused }

func (e *VersionMismatchError) Error() string {
	var reason string
	switch {
	case e.Against == "backup":
		reason = fmt.Sprintf("backup was written by pg_dump %s (major %d), which pg_restore %s (major %d) cannot read; restore it with PostgreSQL %d client tools into a PostgreSQL %d server",
			e.AgainstVersion, e.AgainstMajor, e.ToolVersion, e.ToolMajor, e.AgainstMajor, e.AgainstMajor)
	case e.Tool == "pg_dump":
		reason = fmt.Sprintf("pg_dump %s (major %d) is older than the server %s (major %d); use PostgreSQL %d or newer client tools",
			e.ToolVersion, e.ToolMajor, e.AgainstVersion, e.AgainstMajor, e.AgainstMajor)
	default:
		reason = fmt.Sprintf("pg_restore %s (major %d) does not match the target server %s (major %d); use PostgreSQL %d client tools",
			e.ToolVersion, e.ToolMajor, e.AgainstVersion, e.AgainstMajor, e.AgainstMajor)
	}
	return fmt.Sprintf("%v: %s: %s", ErrRefused, e.Stage, reason)
}

// clientVersion is the version number and major of a "--version" line such as
// "pg_dump (PostgreSQL) 16.4 (Debian 16.4-1.pgdg120+1)" or a server_version
// such as "16.4 (Debian 16.4-1.pgdg120+1)" or "17beta1".
type clientVersion struct {
	number string
	major  int
}

func parseVersion(s string) (clientVersion, error) {
	s = strings.TrimSpace(s)
	for _, tool := range []string{"pg_dump", "pg_restore"} {
		if rest, ok := strings.CutPrefix(s, tool+" (PostgreSQL) "); ok {
			s = rest
			break
		}
	}
	number, _, _ := strings.Cut(s, " ")
	digits := number
	if i := strings.IndexFunc(number, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
		digits = number[:i]
	}
	major, err := strconv.Atoi(digits)
	// Since PostgreSQL 10 the first number is the major; older majors and
	// unparseable strings are refused rather than guessed.
	if err != nil || len(digits) > 3 || major < 10 {
		return clientVersion{}, errors.New("unsupported PostgreSQL version")
	}
	return clientVersion{number, major}, nil
}

// serverVersion reads the server's version over the connection the command
// already uses. server_version_num is authoritative for the major.
func serverVersion(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (clientVersion, error) {
	var text, num string
	if err := q.QueryRowContext(ctx, `SELECT current_setting('server_version'),current_setting('server_version_num')`).Scan(&text, &num); err != nil {
		return clientVersion{}, errors.New("database server version unavailable")
	}
	return parseServerVersion(text, num)
}

func parseServerVersion(text, num string) (clientVersion, error) {
	n, err := strconv.Atoi(num)
	if err != nil || n < 100000 || n > 9999999 {
		return clientVersion{}, errors.New("unsupported PostgreSQL server version")
	}
	number, _, _ := strings.Cut(strings.TrimSpace(text), " ")
	return clientVersion{number, n / 10000}, nil
}

// checkDump enforces pg_dump major >= server major.
func checkDump(stage string, dump, server clientVersion) error {
	if dump.major >= server.major {
		return nil
	}
	return &VersionMismatchError{stage, "pg_dump", dump.number, dump.major, "server", server.number, server.major}
}

// checkArchive enforces pg_restore major >= the major of the pg_dump that
// wrote the backup. It needs no database, so restore checks it first.
func checkArchive(stage string, restore, archive clientVersion) error {
	if archive.major <= restore.major {
		return nil
	}
	return &VersionMismatchError{stage, "pg_restore", restore.number, restore.major, "backup", archive.number, archive.major}
}

// checkRestoreServer enforces pg_restore major == target server major.
func checkRestoreServer(stage string, restore, server clientVersion) error {
	if restore.major == server.major {
		return nil
	}
	return &VersionMismatchError{stage, "pg_restore", restore.number, restore.major, "server", server.number, server.major}
}

// toolMajor runs "--version" on a located tool and parses it.
func toolMajor(ctx context.Context, path string) (string, clientVersion, error) {
	raw, err := toolVersion(ctx, path)
	if err != nil {
		return "", clientVersion{}, err
	}
	v, err := parseVersion(raw)
	if err != nil {
		return "", clientVersion{}, errors.New("PostgreSQL tool version unsupported")
	}
	return raw, v, nil
}

// restoreTool reads pg_restore's version and checks that it can read the
// backup's archive. A manifest records the pg_dump that wrote it; manifests
// written before that field was kept have none, so pg_restore is asked to
// read the archive's table of contents instead.
func restoreTool(ctx context.Context, stage string, t tools, v VerifiedBackup) (clientVersion, error) {
	_, restore, err := toolMajor(ctx, t.restore)
	if err != nil {
		return restore, refuse(stage, err.Error())
	}
	if v.Manifest.PgDump != "" {
		archive, err := parseVersion(v.Manifest.PgDump)
		if err != nil {
			return restore, refuse(stage, "backup records an unsupported pg_dump version")
		}
		return restore, checkArchive(stage, restore, archive)
	}
	if _, _, err = runTool(ctx, t.restore, []string{"--list", filepath.Join(v.Dir, dumpFile)}, nil, time.Minute); err != nil {
		return restore, refuse(stage, fmt.Sprintf("pg_restore %s cannot read this backup's archive; use the client tools of the source server (%s) or newer", restore.number, v.Manifest.Source.ServerVersion))
	}
	return restore, nil
}
