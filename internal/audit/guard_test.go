package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// operationSites maps every non-test `INSERT INTO operations` site to the
// audit action that records it, or to "pending: <why>" (design §2.2: the
// registry guard starts by allowlisting every existing site). The key is
// the file and the operations.action literal ("*" when the action is not a
// literal at the site). An insert in a helper that does not commit maps to
// "<action> via <file> <helper>": that file calls the helper and records the
// action.
var operationSites = map[string]string{
	"internal/machines/admission.go machine.create":               "machine.create",
	"internal/machines/stop.go machine.stop":                      "machine.stop",
	"internal/machines/restart.go machine.start":                  "machine.start",
	"internal/machines/deletion.go machine.delete":                "machine.delete",
	"internal/machines/deletion.go machine.stop":                  "machine.delete", // the implied stop, named in details
	"internal/machines/snapshot.go snapshot.create":               "snapshot.create",
	"internal/machines/snapshot_delivery.go snapshot.delete":      "snapshot.delete",
	"internal/machines/snapshot_restore.go machine.restore":       "snapshot.restore",
	"internal/machines/publication_admission.go snapshot.publish": "publication.create",

	"internal/auth/provisioning.go *":              "pending: user, project and member provisioning keep their admin:<actor> receipt; events with previous_role are slice S3",
	"internal/operations/store.go *":               "pending: generic operation store; each caller is audited at its own site",
	"internal/machines/publication_retention.go *": "pending: publication tombstone and revoke, slice S4",

	"internal/machines/checkpoint_cancel.go machine.checkpoint.cancel":                                                   "checkpoint.discovery.cancel",
	"internal/machines/checkpoint_prelaunch.go machine.checkpoint.abort":                                                 "checkpoint.resume.abort",
	"internal/machines/checkpoint_cleanup.go machine.checkpoint.delete":                                                  "checkpoint.machine.delete",
	"internal/machines/publication_restore_abort.go machine.restore.abort":                                               "publication.restore.abort",
	"internal/machines/publication_restore.go machine.restore.publication":                                               "pending: publication restore (issuer recorded), slice S4",
	"internal/machines/publication_cancel.go snapshot.publish.cancel":                                                    "publication.cancel",
	"internal/machines/publication_cancellation.go snapshot.publish.cancel":                                              "publication.cancel via internal/machines/publication_cancel.go requestPublicationCancellation",
	"internal/machines/checkpoint.go machine.suspend":                                                                    "pending: suspend (issuer recorded), slice S4",
	"internal/machines/checkpoint_resume.go machine.resume":                                                              "pending: resume (issuer recorded), slice S4",
	"internal/machines/checkpoint_collect.go machine.checkpoint.collect":                                                 "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_cold.go machine.checkpoint.cold-recover":                                               "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_cold_disposal.go machine.checkpoint.cold-dispose":                                      "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_cold_launch_recovery.go machine.checkpoint.cold-recover-uncertain":                     "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_cold_contained_recovery.go machine.checkpoint.cold-recover-contained":                  "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_resume_retirement.go machine.checkpoint.resume-retire":                                 "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_resume_disposal.go machine.checkpoint.resume-dispose":                                  "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_ordinary_recovery.go machine.checkpoint.ordinary-resume-recovery":                      "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_ordinary_recovery_repair.go machine.checkpoint.ordinary-resume-recovery-repair":        "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_ordinary_resume_cleanup.go machine.checkpoint.ordinary-resume-cleanup":                 "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_ordinary_resume_disposal.go machine.checkpoint.ordinary-resume-dispose":                "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_ordinary_disposal_repair.go machine.checkpoint.ordinary-disposal-repair":               "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_ordinary_cleanup_repair.go machine.checkpoint.ordinary-cleanup-repair":                 "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_transition_admission.go machine.checkpoint-transition":                                 "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_transition_cancel.go machine.checkpoint-transition-cancel":                             "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_transition_terminal.go machine.checkpoint-transition-terminal":                         "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_transition_ambiguous.go machine.checkpoint-transition-ambiguous":                       "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_transition_ambiguous_disposal.go machine.checkpoint-transition-ambiguous-disposal":     "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_transition_predecessor_disposal.go machine.checkpoint-transition-predecessor-disposal": "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_transition_collect.go machine.checkpoint-transition-collect":                           "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_transition_cleanup.go machine.checkpoint-transition-cleanup":                           "pending: checkpoint operator family, slice S4",
	"internal/machines/checkpoint_transition_disposal.go machine.checkpoint-transition-disposal":                         "pending: checkpoint operator family, slice S4",
	"internal/machines/reboot_collection.go machine.reboot.collect":                                                      "pending: system collection (reboot.*), slice S4",
	"internal/machines/reboot_cleaned_owner.go machine.reboot.collect":                                                   "pending: system collection (reboot.*), slice S4",
}

// operationInsert matches an operations insert in any letter case and
// spacing, optionally schema-qualified or quoted, and captures the action
// literal when the third value is one. anyOperationInsert counts every
// spelling of "insert into operations" so a site the first pattern misses
// (another column order, a reformatted VALUES list) still fails the guard.
var (
	operationInsert    = regexp.MustCompile(`(?i)\bINSERT\s+INTO\s+(?:"?public"?\s*\.\s*)?"?operations"?\s*\([^)]*\)\s*VALUES\s*\(\s*\$1\s*,\s*\$2\s*,\s*(?:'([a-z0-9_.-]+)')?`)
	anyOperationInsert = regexp.MustCompile(`(?i)\bINSERT\s+INTO\s+(?:"?public"?\s*\.\s*)?"?operations"?(?:[^A-Za-z0-9_"]|$)`)
)

// operationInsertKeys returns the guard key suffix (the action literal, or
// "*") of every operations insert in src, and how many inserts the key
// pattern could not read.
func operationInsertKeys(src string) (actions []string, unread int) {
	for _, m := range operationInsert.FindAllStringSubmatch(src, -1) {
		action := m[1]
		if action == "" {
			action = "*"
		}
		actions = append(actions, action)
	}
	return actions, len(anyOperationInsert.FindAllStringIndex(src, -1)) - len(actions)
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatal("repository root not found")
	}
	return root
}

// productFiles returns every non-test Go file under internal and cmd.
func productFiles(t *testing.T) map[string]string {
	t.Helper()
	root := repoRoot(t)
	out := map[string]string{}
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			out[filepath.ToSlash(rel)] = string(b)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// TestOperationSitesAreAuditedOrAllowlisted fails when an operations insert
// is added without an audit action or an explicit pending reason, and when
// a site mapped to an action stops recording it.
func TestOperationSitesAreAuditedOrAllowlisted(t *testing.T) {
	seen := map[string]int{}
	total, unread := 0, 0
	files := productFiles(t)
	for path, src := range files {
		actions, n := operationInsertKeys(src)
		total += len(actions) + n
		if n != 0 {
			unread += n
			t.Errorf("%s: %d operations inserts the guard cannot read; spell them INSERT INTO operations(...) VALUES($1,$2,'action',...)", path, n)
		}
		for _, action := range actions {
			key := path + " " + action
			seen[key]++
			want, ok := operationSites[key]
			if !ok {
				t.Errorf("unaudited operations insert %s: add an audit event or a pending reason to operationSites", key)
				continue
			}
			if strings.HasPrefix(want, "pending: ") {
				continue
			}
			// An audited key names one site. A second insert of the same
			// action in the same file is a new path that the file-level
			// check below cannot tell apart from the audited one.
			if seen[key] > 1 {
				t.Errorf("second operations insert %s: operationSites maps one audited site per file and action; record the new path and extend the guard", key)
			}
			recorder := src
			if action, via, ok := strings.Cut(want, " via "); ok {
				file, helper, _ := strings.Cut(via, " ")
				want, recorder = action, files[file]
				if helper == "" || !strings.Contains(recorder, helper+"(") || !strings.Contains(src, "func "+helper+"(") {
					t.Errorf("%s is mapped to %s, which does not call a helper of this file", key, via)
				}
			}
			if _, ok = Actions[want]; !ok || !strings.Contains(recorder, `audit.RecordAndCommit(`) || !strings.Contains(recorder, `"`+want+`"`) {
				t.Errorf("%s is mapped to %s but does not record it", key, want)
			}
		}
	}
	var stale []string
	for key := range operationSites {
		if seen[key] == 0 {
			stale = append(stale, key)
		}
	}
	sort.Strings(stale)
	if len(stale) != 0 {
		t.Errorf("operationSites entries with no site: %v", stale)
	}
	// The guard must be seeing the product's inserts at all.
	if total-unread < 40 {
		t.Errorf("%d operations inserts read by the guard pattern; it is not seeing the product", total-unread)
	}
}

// TestOperationInsertPatternCatchesSpellingVariants pins that the guard
// reads or counts every spelling of an operations insert, so a site cannot
// escape it by letter case, spacing, quoting or a schema prefix.
func TestOperationInsertPatternCatchesSpellingVariants(t *testing.T) {
	for _, c := range []struct {
		src    string
		action string
		unread int
	}{
		{"`INSERT INTO operations(id,project_id,action) VALUES($1,$2,'machine.stop')`", "machine.stop", 0},
		{"`insert into operations(id,project_id,action) values($1,$2,'machine.stop')`", "machine.stop", 0},
		{"`INSERT  INTO\n\toperations (id, project_id, action)\n VALUES ( $1 , $2 , 'machine.stop' )`", "machine.stop", 0},
		{"`InSeRt InTo public.operations(id,project_id,action) VALUES($1,$2,'machine.stop')`", "machine.stop", 0},
		{"`INSERT INTO \"operations\"(id,project_id,action) VALUES($1,$2,'machine.stop')`", "machine.stop", 0},
		{"`INSERT INTO \"public\".\"operations\"(id,project_id,action) VALUES($1,$2,'machine.stop')`", "machine.stop", 0},
		{"`INSERT INTO operations(id,project_id,action) VALUES($1,$2,$3)`", "*", 0},
		{"`INSERT INTO operations(action,id,project_id) VALUES('machine.stop',$1,$2)`", "", 1},
		{"`insert into operations select * from staged`", "", 1},
		{"`INSERT INTO operations\nSELECT $1,$2,'machine.stop'`", "", 1},
		{"`INSERT INTO operation_events(id) VALUES($1,$2,'x')`", "", 0},
		{"`INSERT INTO checkpoint_operations(id) VALUES($1,$2,'x')`", "", 0},
		{"`INSERT INTO operations_archive(id) VALUES($1,$2,'x')`", "", 0},
	} {
		actions, unread := operationInsertKeys(c.src)
		got := ""
		if len(actions) == 1 {
			got = actions[0]
		} else if len(actions) > 1 {
			t.Errorf("%s: %d keys", c.src, len(actions))
		}
		if got != c.action || unread != c.unread {
			t.Errorf("%s: key %q unread %d, want %q and %d", c.src, got, unread, c.action, c.unread)
		}
	}
}

// TestChainIsWrittenOnlyByRecordAndCommit keeps the head and the event
// table out of every product file but this package, and keeps every
// audited call site from committing after it appends: RecordAndCommit is
// the commit (design §4.1).
func TestChainIsWrittenOnlyByRecordAndCommit(t *testing.T) {
	fset := token.NewFileSet()
	calls := 0
	for path, src := range productFiles(t) {
		if strings.HasPrefix(path, "internal/audit/") {
			continue
		}
		if strings.Contains(src, "audit_chain_head") || strings.Contains(src, "audit_events") {
			t.Errorf("%s names an audit table; only internal/audit may", path)
		}
		if !strings.Contains(src, "audit.RecordAndCommit(") {
			continue
		}
		f, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			var body *ast.BlockStmt
			switch fn := n.(type) {
			case *ast.FuncDecl:
				body = fn.Body
			case *ast.FuncLit:
				body = fn.Body
			default:
				return true
			}
			if body == nil {
				return true
			}
			record := token.NoPos
			ast.Inspect(body, func(m ast.Node) bool {
				if _, nested := m.(*ast.FuncLit); nested && m != n {
					return false
				}
				call, ok := m.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if x, ok := sel.X.(*ast.Ident); ok && x.Name == "audit" && sel.Sel.Name == "RecordAndCommit" {
					calls++
					if !record.IsValid() || call.Pos() < record {
						record = call.Pos()
					}
				}
				return true
			})
			if !record.IsValid() {
				return true
			}
			ast.Inspect(body, func(m ast.Node) bool {
				if _, nested := m.(*ast.FuncLit); nested && m != n {
					return false
				}
				if call, ok := m.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Commit" && call.Pos() > record {
						t.Errorf("%s: Commit after audit.RecordAndCommit", fset.Position(call.Pos()))
					}
				}
				return true
			})
			return true
		})
	}
	if calls < 20 {
		t.Fatalf("found %d audit.RecordAndCommit calls; the guard is not seeing the producers", calls)
	}
}
