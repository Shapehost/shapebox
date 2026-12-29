package migrations

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Reviewed SQL literals for the 26 additional FK candidates and one
// retained text ID in the schema 101 transfer inventory. Repeated entries
// are distinct statements. IU means INSERT ... ON CONFLICT DO UPDATE.
// sessionSurfaces holds child deletions executed by pruneSessionBatch.
var transferReviewWriters = map[string]string{
	"machine_checkpoint_reservations": `
 I:suspendTx U:CancelCheckpointDiscovery U:CompleteOrdinaryResumeDisposal
 U:CompleteCheckpointCollect U:CompleteCheckpointCleanup U:CompleteCheckpointResumeDisposal
 U:completeTransitionPredecessorDisposal U:CompleteOrdinaryResumeCleanup U:releaseSuspendDisposedHold
 U:completeTransitionCollect U:CompleteCheckpointSuspendAbort U:CompleteRebootCollection U:completeTransitionCleanup`,
	"machine_idle_policies": `
 U:CancelCheckpointDiscovery U:Suspend IU:suspendTx IU:SetIdlePolicy U:RecordActivity U:RecordTerminalInput
 U:RecordApplicationActivity U:wake U:CompleteCheckpointSuspendAbort U:ReconcileIdle
 U:reconcileIdleMachine U:reconcileIdleMachine U:AdmitExecJob U:admitExec`,
	"machine_running_intervals":  "IU:applyDamageStartup IU:recordRunningInterval",
	"machine_keepalive_leases":   "D:AcquireKeepalive I:AcquireKeepalive U:changeKeepalive U:changeKeepalive",
	"machine_activity_reporters": "D:RecordApplicationActivity IU:RecordApplicationActivity",
	"desktop_attachments":        "D:sessionSurfaces U:retireMachineSessions I:ConsumeDesktopTicketFor U:desktopAttachment U:ReleaseDesktopAttachment U:RevokeDesktop",
	"desktop_tickets":            "D:sessionSurfaces D:IssueDesktopTicket I:IssueDesktopTicket U:ConsumeDesktopTicketFor",
	"preview_attachments":        "D:sessionSurfaces U:retireMachineSessions U:revokePreview I:attachPreviewAdmitted U:previewAttachment D:DiscardPreviewAttachment U:ReleasePreviewAttachment",
	"preview_browser_sessions":   "D:sessionSurfaces I:consumePreviewTicket U:cprecovery.fence",
	"preview_tickets":            "D:sessionSurfaces D:issuePreviewTicket I:issuePreviewTicket U:consumePreviewTicket",
	"terminal_tickets":           "D:purgeTerminalTickets I:IssueTerminalTicket U:consumeTerminalTicket D:sessionSurfaces",
	"session_record_tombstones":  "I:pruneSessionBatch",
	"machine_reboot_retirements": "U:AdmitRebootRetirement I:AdmitRebootRetirement U:CompleteRebootRetirement",
	"machine_reboot_collections": `
 I:admitRebootCleanedCollection I:admitRebootCheckpointDeletedCollection I:AdmitRebootCollection
 U:CompleteRebootCollection U:CompleteRebootCollection I:admitRebootDeletedCollection`,
	"machine_reboot_collection_repairs":          "I:AdmitRebootCollectionRepair",
	"machine_reboot_collection_grants":           "I:AuthorizeRebootCollection",
	"machine_reboot_collection_copy_releases":    "I:CompleteRebootCollection",
	"checkpoint_damage_diagnoses":                "I:ObserveCheckpointDamage",
	"checkpoint_damage_probes":                   "IU:CheckpointDamageProbe",
	"checkpoint_resume_failures":                 "D:RecordCheckpointResumeFailure IU:RecordCheckpointResumeFailure",
	"checkpoint_suspend_residue_disposals":       "I:DisposeCheckpointSuspendResidue U:CompleteCheckpointSuspendResidueDisposal",
	"machine_runtime_observations":               "I:applyDamageStartup I:completeTransitionResume I:ObserveRuntime I:ObserveRuntime I:CompleteCheckpointCold I:CompleteResume",
	"machine_vmm_exits":                          "D:RecordVMMExit IU:RecordVMMExit",
	"publication_restore_attempts":               "I:ReportPublicationRestoreFailure",
	"publication_restore_failures":               "I:ReportPublicationRestoreFailure U:ReportPublicationRestoreFailure",
	"snapshot_publication_cancellation_refusals": "IU:RefusePublicationCancellation",
	"snapshot_publication_journal_retirements":   "I:RetirePublicationJournal",
}

func transferSQLWriters(t *testing.T) map[string][]string {
	// Include both known dynamic forms, the session parent table selector
	// and the restore schema qualifier. This cannot prove reachability,
	// validate predicates or resolve arbitrary generated SQL.
	write := regexp.MustCompile(`(?i)\b(insert\s+into|update|delete\s+from|merge\s+into|truncate(?:\s+table)?)\s+(?:only\s+)?(?:"?\w+"?\.)?"?([a-z][a-z0-9_]*)`)
	upsert := regexp.MustCompile(`(?i)\bdo\s+update\b`)
	got := map[string][]string{}
	match := func(sql, writer string) {
		for _, m := range write.FindAllStringSubmatch(sql, -1) {
			table, verb := strings.ToLower(m[2]), strings.ToUpper(m[1][:1])
			if verb == "I" && upsert.MatchString(sql) {
				verb = "IU"
			}
			got[table] = append(got[table], verb+":"+writer)
		}
	}
	var prune transferPruneSites
	for _, root := range []string{"internal", "cmd", "migrations"} {
		err := filepath.WalkDir(filepath.Join("..", root), func(file string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() && entry.Name() == "testdata" {
				return filepath.SkipDir
			}
			if !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			scanTransferFile(t, f, match, &prune)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if prune.deletes != 1 || len(prune.tables) != 4 {
		t.Fatalf("review dynamic session deletes: %d sites, tables %v", prune.deletes, prune.tables)
	}
	for _, table := range prune.tables {
		match("DELETE FROM "+table, "pruneSessionBatch")
	}
	return got
}

type transferPruneSites struct {
	tables  []string
	deletes int
}

func scanTransferFile(t *testing.T, f *ast.File, match func(string, string), prune *transferPruneSites) {
	t.Helper()
	pkg := f.Name.Name
	scan := func(node ast.Node, writer string) {
		if pkg != "machines" && pkg != "auth" {
			writer = pkg + "." + writer
		}
		ast.Inspect(node, func(n ast.Node) bool {
			switch expr := n.(type) {
			case *ast.BasicLit:
				if expr.Kind == token.STRING {
					match(transferString(t, expr), writer)
				}
			case *ast.KeyValueExpr:
				if key, ok := expr.Key.(*ast.Ident); ok && writer == "sessionSurfaces" && key.Name == "table" {
					prune.tables = append(prune.tables, transferString(t, expr.Value))
				}
			case *ast.BinaryExpr:
				if expr.Op != token.ADD {
					return true
				}
				lit, ok := expr.X.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				prefix := strings.ToUpper(strings.TrimSpace(transferString(t, lit)))
				if prefix != "UPDATE" && prefix != "INSERT INTO" && prefix != "DELETE FROM" {
					return true
				}
				switch tail := expr.Y.(type) {
				case *ast.CallExpr:
					if fn, ok := tail.Fun.(*ast.Ident); ok && fn.Name == "q" && len(tail.Args) == 1 && writer == "cprecovery.fence" {
						match(prefix+" "+transferString(t, tail.Args[0]), writer)
						return true
					}
				case *ast.SelectorExpr:
					if writer == "pruneSessionBatch" && tail.Sel.Name == "table" && prefix == "DELETE FROM" {
						prune.deletes++
						return true
					}
					if writer == "audit.RecordAndCommit" && tail.Sel.Name == "head" && prefix == "UPDATE" {
						// Audit chain head, outside the transfer table set.
						return true
					}
				}
				t.Errorf("review dynamic %s target in %s", prefix, writer)
			}
			return true
		})
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			scan(d, d.Name.Name)
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if v, ok := spec.(*ast.ValueSpec); ok {
					scan(v, v.Names[0].Name)
				}
			}
		}
	}
}

func transferString(t *testing.T, expr ast.Expr) string {
	t.Helper()
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		t.Fatalf("expected literal table expression, got %T", expr)
	}
	s, err := strconv.Unquote(lit.Value)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestTransferFenceWriterInventory(t *testing.T) {
	got := transferSQLWriters(t)
	check := func(table, writers string) {
		t.Helper()
		expected := strings.Fields(writers)
		slices.Sort(expected)
		slices.Sort(got[table])
		if !slices.Equal(got[table], expected) {
			t.Errorf("review %s writers: got %v, want %v", table, got[table], expected)
		}
	}
	for table, writers := range transferInitialWriters {
		check(table, writers)
	}
	for table, writers := range transferReviewWriters {
		check(table, writers)
	}
	// Both session eviction paths cascade to idle reporters and leases.
	got["auth_sessions"] = slices.DeleteFunc(got["auth_sessions"], func(site string) bool { return !strings.HasPrefix(site, "D:") })
	check("auth_sessions", "D:newSessionAt D:newSessionAt")
}
