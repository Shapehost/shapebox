package machines

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Source-scan guard of docs/qualification-anchor-retention.md §2.4: migration
// 0070 compacts generation anchors out of node_qualifications into
// node_qualification_anchors, so a reader of an older qualification that
// reads only node_qualifications silently loses compacted generations. Every
// SQL literal of production code (and every line of the lab scripts) that
// names node_qualifications must be one of:
//   - a current-row reader: each of its node_qualifications references is
//     joined through nodes.qualification_id (the current row is never a
//     prune victim);
//   - a ledger-aware historical reader: the same literal reads
//     node_qualification_anchors;
//   - an entry of qualificationReaderAllowlist, which says why it needs no
//     ledger (keyed by request key or challenge ID, a write, the prune
//     itself, or a live-first read whose ledger read follows it).

type qualificationReaderAllowed struct {
	file, contains, reason string
	// requires must also appear in the same file (the ledger read of a
	// live-first reader).
	requires string
}

var qualificationReaderAllowlist = []qualificationReaderAllowed{
	{file: "internal/enrollment/qualification.go", contains: "WHERE node_id=$1 AND request_key=$2", reason: "Challenge's idempotent lookup by request key (R5)"},
	{file: "internal/enrollment/qualification.go", contains: "SELECT count(*),COALESCE(bool_or(", reason: "Challenge's cap, pending and rate counts over live rows"},
	{file: "internal/enrollment/qualification.go", contains: "INSERT INTO node_qualifications(", reason: "the new challenge row"},
	{file: "internal/enrollment/qualification.go", contains: "WHERE id=$1 AND node_id=$2 FOR UPDATE", reason: "AcceptQualification's row by challenge ID"},
	{file: "internal/enrollment/qualification.go", contains: "UPDATE node_qualifications SET receipt_sha256=", reason: "acceptance write"},
	{file: "internal/enrollment/qualification_recovery.go", contains: "WHERE node_id=$1 AND request_key=$2 FOR UPDATE", reason: "recovery status and retirement by request key (R5)"},
	{file: "internal/enrollment/qualification_recovery.go", contains: "UPDATE node_qualifications SET retired_at=", reason: "retirement write"},
	{file: "internal/enrollment/qualification_retention.go", contains: "WITH boundary AS (SELECT issued_at,id FROM node_qualifications", reason: "the prune's victim select"},
	{file: "internal/enrollment/qualification_retention.go", contains: "WITH removed AS (DELETE FROM node_qualifications", reason: "the prune's move into tombstones, after the ledger copy"},
	{file: "internal/machines/qualification_anchors.go", contains: "ORDER BY accepted_at DESC,id LIMIT 1", reason: "restart's live read (R1); its ledger read follows it", requires: "FROM node_qualification_anchors WHERE node_id=$1 AND generation_sha256=$2 ORDER BY accepted_at DESC,challenge_id LIMIT 1"},
	{file: "scripts/lab/m5_lab02/observe-qualification.sh", contains: "ORDER BY q.issued_at DESC LIMIT 40", reason: "lab observation of the 40 newest rows (R6), never pruned"},
	{file: "scripts/lab/m5_lab02/observe-qualification.sh", contains: "q.accepted_at IS NULL AND q.retired_at IS NULL AND q.expires_at > now()", reason: "lab observation of pending rows (R6), never pruned"},
	{file: "scripts/lab/m3_lab02_qga/observe-terminal.sh", contains: "q.issued_at BETWEEN", reason: "lab observation of one run's window, run during it (R6)"},
	{file: "scripts/lab/test_m3_lab02_operator_helpers.py", contains: "self.assertIn(", reason: "test of observe-terminal.sh's text"},
}

var currentQualificationJoin = regexp.MustCompile(`\b(?:ON|AND)\s+(?:q\.id\s*=\s*n\.qualification_id|n\.qualification_id\s*=\s*q\.id)\b`)
var qualificationTableName = regexp.MustCompile(`\bnode_qualifications\b`)

// qualificationReaderViolations classifies every node_qualifications
// reference in files (repository-relative path -> content). It returns one
// line per unclassified reference, and one per allowlist entry that no longer
// matches anything (so a stale entry cannot hide a new reader later).
func qualificationReaderViolations(files map[string][]byte) []string {
	var out []string
	used := make([]bool, len(qualificationReaderAllowlist))
	classify := func(file, text string, line int) {
		n := len(qualificationTableName.FindAllString(text, -1))
		if n == 0 {
			return
		}
		if strings.Contains(text, "node_qualification_anchors") {
			return
		}
		if len(currentQualificationJoin.FindAllString(text, -1)) >= n {
			return
		}
		for i, a := range qualificationReaderAllowlist {
			if a.file == file && strings.Contains(text, a.contains) && (a.requires == "" || strings.Contains(string(files[file]), a.requires)) {
				used[i] = true
				return
			}
		}
		out = append(out, file+":"+strconv.Itoa(line)+": node_qualifications read without the anchor ledger: "+firstLine(text))
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		body := files[name]
		if strings.HasSuffix(name, ".go") {
			fset := token.NewFileSet()
			f, e := parser.ParseFile(fset, name, body, 0)
			if e != nil {
				out = append(out, name+": "+e.Error())
				continue
			}
			ast.Inspect(f, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				text, e := strconv.Unquote(lit.Value)
				if e != nil {
					text = lit.Value
				}
				classify(name, text, fset.Position(lit.Pos()).Line)
				return true
			})
			continue
		}
		for i, line := range strings.Split(string(body), "\n") {
			classify(name, line, i+1)
		}
	}
	for i, a := range qualificationReaderAllowlist {
		if !used[i] {
			if _, ok := files[a.file]; ok {
				out = append(out, a.file+": stale allowlist entry ("+a.reason+"): "+a.contains)
			}
		}
	}
	return out
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

// repositoryQualificationSources reads every production Go file and every lab
// script of the repository that names node_qualifications. Tests and
// migrations are out of scope: migrations define the table, and tests read
// it to check it.
func repositoryQualificationSources(t *testing.T) map[string][]byte {
	t.Helper()
	root, e := filepath.Abs(filepath.Join("..", ".."))
	if e != nil {
		t.Fatal(e)
	}
	files := map[string][]byte{}
	e = filepath.WalkDir(root, func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == ".git" || rel == "migrations" || rel == "docs" || strings.HasPrefix(d.Name(), ".") && rel != "." || d.Name() == "node_modules" || d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		code := strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go")
		script := strings.HasPrefix(rel, "scripts/") && (strings.HasSuffix(rel, ".sh") || strings.HasSuffix(rel, ".py"))
		if !code && !script {
			return nil
		}
		body, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		if qualificationTableName.Match(body) {
			files[rel] = body
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	return files
}

func TestHistoricalQualificationReadersReadTheLedger(t *testing.T) {
	files := repositoryQualificationSources(t)
	for _, want := range []string{"internal/machines/qualification_anchors.go", "internal/enrollment/qualification_retention.go", "internal/machines/restart_generation.go", "scripts/lab/m5_lab02/observe-qualification.sh"} {
		if files[want] == nil {
			t.Fatal("scan missed", want)
		}
	}
	if v := qualificationReaderViolations(files); len(v) != 0 {
		t.Fatalf("unclassified node_qualifications readers:\n%s", strings.Join(v, "\n"))
	}
	// The ledger is classified for the reboot fence like the tombstones.
	fence, e := os.ReadFile(filepath.Join("..", "..", "migrations", "reboot_fence_completeness_integration_test.go"))
	if e != nil {
		t.Fatal(e)
	}
	if !regexp.MustCompile(`"node_qualification_anchors":\s*"compacted generation anchors; node scoped, no machine lineage"`).Match(fence) {
		t.Fatal("reboot fence completeness does not classify node_qualification_anchors")
	}
}

// TestHistoricalQualificationReaderGuardCatchesPlantedReaders exercises the
// guard on planted fixtures: a new historical reader without the ledger, a
// subquery over history hidden in a current-row reader, a script line, a
// live-first read whose ledger read is gone and a stale allowlist entry all
// fail; the ledger-aware spellings pass.
func TestHistoricalQualificationReaderGuardCatchesPlantedReaders(t *testing.T) {
	src := func(lit string) []byte {
		return []byte("package machines\n\nconst q = `" + lit + "`\n")
	}
	base := repositoryQualificationSources(t)
	for name, tc := range map[string]struct {
		file string
		body []byte
		ok   bool
	}{
		"historical_reader":     {"internal/machines/planted.go", src(`SELECT DISTINCT generation_sha256 FROM node_qualifications WHERE node_id=$1 AND accepted_at IS NOT NULL`), false},
		"hidden_subquery":       {"internal/machines/planted.go", src(`SELECT 1 FROM nodes n JOIN node_qualifications q ON q.id=n.qualification_id WHERE EXISTS(SELECT 1 FROM node_qualifications h WHERE h.node_id=n.id)`), false},
		"script_line":           {"scripts/lab/planted.sh", []byte("SELECT generation_sha256 FROM node_qualifications WHERE accepted_at IS NOT NULL;\n"), false},
		"allowlisted_elsewhere": {"internal/machines/planted.go", src(`SELECT id FROM node_qualifications WHERE node_id=$1 AND request_key=$2`), false},
		"ledger_union":          {"internal/machines/planted.go", src(`SELECT generation_sha256 FROM node_qualifications WHERE node_id=$1 UNION SELECT generation_sha256 FROM node_qualification_anchors WHERE node_id=$1`), true},
		"current_row":           {"internal/machines/planted.go", src(`SELECT q.receipt FROM nodes n JOIN node_qualifications q ON q.id=n.qualification_id WHERE n.id=$1`), true},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string][]byte{}
			for k, v := range base {
				files[k] = v
			}
			files[tc.file] = tc.body
			v := qualificationReaderViolations(files)
			if (len(v) == 0) != tc.ok {
				t.Fatalf("guard answer %v for planted %s: %v", len(v) == 0, name, v)
			}
		})
	}
	// Restart's live-first read without its ledger read fails.
	files := map[string][]byte{}
	for k, v := range base {
		files[k] = v
	}
	anchors := string(files["internal/machines/qualification_anchors.go"])
	files["internal/machines/qualification_anchors.go"] = []byte(strings.Replace(anchors, "FROM node_qualification_anchors WHERE node_id=$1 AND generation_sha256=$2 ORDER BY", "FROM node_qualifications WHERE node_id=$1 AND generation_sha256=$2 ORDER BY", 1))
	if v := qualificationReaderViolations(files); len(v) == 0 {
		t.Fatal("restart live read without its ledger read passed")
	}
	// A reader that dropped its ledger branch fails (the pair reader).
	files["internal/machines/qualification_anchors.go"] = []byte(strings.Replace(anchors, " OR EXISTS(SELECT 1 FROM node_qualification_anchors WHERE node_id=$1 AND generation_sha256=$2 AND host_generation=$3::jsonb)", "", 1))
	if v := qualificationReaderViolations(files); len(v) == 0 {
		t.Fatal("pair reader without its ledger branch passed")
	}
	// A stale allowlist entry fails.
	files["internal/machines/qualification_anchors.go"] = []byte(anchors)
	files["scripts/lab/m5_lab02/observe-qualification.sh"] = []byte("# no reader left\n")
	if v := qualificationReaderViolations(files); len(v) == 0 {
		t.Fatal("stale allowlist entry passed")
	}
}
