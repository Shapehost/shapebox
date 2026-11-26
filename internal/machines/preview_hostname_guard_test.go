package machines

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// SEC-08 source guard: a preview route host is never released for reuse.
// preview_routes.expected_host is UNIQUE and no source deletes, truncates or
// rewrites a route row's host, project or machine, so every route row is its
// own permanent tombstone: once issued, a hostname can only ever name the
// route (and so the project and machine) it was first bound to. A restore
// from an older backup is outside this guard (docs/runbooks/preview-domain.md).
func TestSEC08PreviewHostnamesAreNeverReleased(t *testing.T) {
	root := filepath.Join("..", "..")
	migration, e := os.ReadFile(filepath.Join(root, "migrations", "0031_preview_authority.sql"))
	if e != nil {
		t.Fatal(e)
	}
	create := string(migration)
	create = create[strings.Index(create, "CREATE TABLE preview_routes"):]
	create = create[:strings.Index(create, ");")]
	if !strings.Contains(create, "expected_host text NOT NULL UNIQUE") || strings.Contains(strings.ToUpper(create), "ON DELETE") {
		t.Fatal("preview_routes no longer keeps expected_host unique and undeletable through its references")
	}
	forbidden := []*regexp.Regexp{
		regexp.MustCompile(`(?is)\bdelete\s+from\s+preview_routes\b`),
		regexp.MustCompile(`(?is)\btruncate\s+(table\s+)?(only\s+)?[a-z_,\s]*\bpreview_routes\b`),
		regexp.MustCompile(`(?is)\bdrop\s+table\s+(if\s+exists\s+)?preview_routes\b`),
		regexp.MustCompile(`(?is)\balter\s+table\s+(if\s+exists\s+)?(only\s+)?preview_routes\b`),
	}
	scanned := 0
	e = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "output", "node_modules", "private":
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, "_test.go") || (!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql") && !strings.HasSuffix(path, ".sh")) {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned++
		for _, re := range forbidden {
			if loc := re.FindIndex(raw); loc != nil {
				t.Errorf("%s releases or rebinds a preview route host: %q", path, raw[loc[0]:loc[1]])
			}
		}
		if clause := rebindingUpdate(string(raw)); clause != "" {
			t.Errorf("%s rebinds a preview route host: %q", path, clause)
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	if scanned < 100 {
		t.Fatal("guard scanned too few files", scanned)
	}
}

var routeUpdate = regexp.MustCompile(`(?is)\bupdate\s+preview_routes\s+set\s+(.*?)(\bwhere\b|\breturning\b|\bfrom\b|;|` + "`" + `|$)`)
var boundColumn = regexp.MustCompile(`(?i)\b(expected_host|project_id|machine_id|id)\s*=`)

// rebindingUpdate returns the first SET clause of an UPDATE on preview_routes
// that assigns the host or the route's identity, or "".
func rebindingUpdate(src string) string {
	for _, m := range routeUpdate.FindAllStringSubmatch(src, -1) {
		if boundColumn.MatchString(m[1]) {
			return m[1]
		}
	}
	return ""
}

// The guard's patterns catch the statements they are meant to catch.
func TestSEC08PreviewHostnameGuardPatterns(t *testing.T) {
	for _, s := range []string{"UPDATE preview_routes SET expected_host=$2 WHERE id=$1", "update preview_routes\n set phase='ready', machine_id = $3 where id=$1", "UPDATE preview_routes SET id=$2"} {
		if rebindingUpdate(s) == "" {
			t.Fatal("missed", s)
		}
	}
	for _, s := range []string{"UPDATE preview_routes SET discovery_result=$2,phase='ready' WHERE id=$1 RETURNING id", "UPDATE preview_routes SET revoked_at=clock_timestamp(),phase='revoked' WHERE id=$1 AND project_id=$2", "UPDATE preview_attachments a SET revoked_at=now() FROM preview_routes r WHERE r.id=a.preview_id"} {
		if rebindingUpdate(s) != "" {
			t.Fatal("false positive", s)
		}
	}
	src := "x := `DELETE FROM preview_routes WHERE id=$1`"
	if !regexp.MustCompile(`(?is)\bdelete\s+from\s+preview_routes\b`).MatchString(src) {
		t.Fatal("delete pattern missed")
	}
}
