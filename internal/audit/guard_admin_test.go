package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// adminSites maps every function in adminPackages that authorizes a
// platform administrator through admin or a direct flag check, or sets
// the flag in a literal, to what it records. Under design §2.2 the registry
// guard covers "an admin or member authorization helper" as well as operations
// inserts. The key is the file and the function name. A value is one of:
//
//   - "<action>" or "<a>|<b>|...": every action is registered, its literal is
//     named by the function or by a function of the same package that it
//     calls or that calls it, and that function's file records with
//     audit.RecordAndCommit;
//   - "read: <why>": the function and every function of the package that it
//     calls name no SQL that writes (INSERT INTO, UPDATE ... SET, DELETE
//     FROM, TRUNCATE), so it changes nothing that an event would record;
//   - "recheck: <why>": the function takes no actor: it re-checks that the
//     stored issuer of an admitted command is still an administrator, on a
//     node path whose completion is a later slice (design §8).
//
// A new administrator path without an entry fails the guard; so does an
// entry whose action literal, recorder or read-only shape is gone.
var adminSites = map[string]string{
	"internal/machines/upgrade_authorize.go canReviewUpgrade":                  "read: compares the authenticated principal with the session in memory. Issuance rechecks authority under lock and appendUpgrade records node.upgrade.authorize",
	"internal/machines/teardown_sessions.go submit":                            "read: verifies one signature in memory, releaseTeardownExportWindow locks both sessions and audits the disclosure",
	"internal/machines/upgrade_heartbeat_login.go ReviewUpgradeHeartbeatLogin": "read: pairs a reviewed login with the current administrator and locked session before registration",
	"internal/machines/upgrade_heartbeat_source.go ReviewUpgradeHeartbeat":     "read: validates a snapshot in memory. Registration and confirmation each audit the original session under lock",
	"internal/machines/upgrade_heartbeat_reviewer.go heartbeatOperator":        "node.upgrade.heartbeat.register|node.upgrade.heartbeat.confirm",

	"internal/machines/preview_customer_proof.go lockCustomerProof":          "preview.customer.issue|preview.customer.verify",
	"internal/machines/preview_customer_withdraw.go withdrawCustomerPreview": "preview.customer.withdraw",

	"internal/machines/teardown_installation_audit.go qualificationSequence": "read: compare historical ticket issuer and node flags against the assigned enrollment",
	"internal/machines/teardown_inventory_paired_release.go pairedExportTip": "read: compare both active approvers and the audit tip in a read-only snapshot before and after the separately audited export",
	"internal/nodeteardown/inventory_paired_revalidation.go observe":         "read: reconstruct the review authority only after matching the witnessed export and verifying a fresh issuer signature",
	"internal/nodeteardown/inventory_paired_revalidation.go refreshBound":    "read: compare the paired review administrator before challenging the issuer without issuing a command",

	"internal/machines/teardown_inventory_handoff.go checkTeardownApprovers":           "read: verify both recipients before sending the digest, releaseTeardownExportWindow locks both again and records the export",
	"internal/machines/teardown_inventory_approval.go releaseTeardownExportWindow":     "node.inventory.export",
	"internal/machines/teardown_inventory_successor.go matches":                        "read: compare the platform administrator flag on the witnessed export event",
	"internal/machines/teardown_assignment_read.go readTeardownAssignmentsWithRefresh": "read: read-only audit and assignment preimages under an independent witness review",

	"internal/machines/upgrade_maintenance.go lockUpgradeMaintenance":    "read: locks the administrator, node and capacity for assessment without issuing an upgrade",
	"internal/nodeteardown/inventory_revalidation.go refresh":            "read: compare pinned administrator status before verifying a fresh signed observation, without issuing a command",
	"internal/nodeteardown/inventory_freshness.go source":                "read: offline witness checks current administrator status before challenging the audit tip, without issuing a command",
	"internal/machines/teardown_inventory.go teardownEvidenceInSnapshot": "read: REPEATABLE READ owner review cannot use admin's FOR SHARE in a read-only transaction",
	"internal/nodeteardown/inventory_issuer.go verifyHistoryPreview":     "read: offline preview checks independent current authority, without issuing a teardown command",

	"internal/nodeteardown/inventory_contract_integration.go checkInventoryFixture": "read: integration-only simulated administrator for offline history verification",

	"internal/machines/store.go ConfigureCapacity":                                          "node.capacity.set",
	"internal/machines/store.go ConfigureQuota":                                             "quota.machine.set",
	"internal/machines/store.go RegisterTemplate":                                           "template.register",
	"internal/machines/publication.go ConfigurePublicationQuota":                            "quota.publication.set",
	"internal/machines/node_maintenance_mode.go SetNodeMaintenanceMode":                     "node.maintenance.set",
	"internal/machines/node_maintenance.go NodeMaintenancePlan":                             "read: the drain and upgrade assessment reads one REPEATABLE READ snapshot",
	"internal/machines/publication_credential_holders.go GrantPublicationCredentialHolder":  "publication.holder.grant",
	"internal/machines/publication_credential_holders.go RevokePublicationCredentialHolder": "publication.holder.revoke",
	"internal/machines/publication_credential_holders.go MarkPublicationCredentialRotated":  "publication.holder.rotated",
	"internal/machines/publication_credential_holders.go PublicationCredentialHolderPage":   "read: the holder list",
	"internal/machines/publication_collection_reassign.go ReassignPublicationCollection":    "publication.collection.reassign",
	"internal/machines/reboot_retirement.go RegisterRebootRoot":                             "reboot.root.register",
	"internal/machines/reboot_collection.go AdmitRebootCollectionRepair":                    "reboot.collect.repair",

	"internal/machines/checkpoint_transition_preparation.go ApproveCheckpointTransitionPolicy":             "transition_policy.create",
	"internal/machines/checkpoint_transition_preparation.go RevokeCheckpointTransitionPolicy":              "transition_policy.revoke",
	"internal/machines/checkpoint_transition_preparation.go PrepareCheckpointTransition":                   "checkpoint.transition.prepare",
	"internal/machines/checkpoint_transition_observation.go requestTransitionOwnershipObservation":         "checkpoint.transition.observe",
	"internal/machines/checkpoint_transition_ambiguous.go requestTransitionAmbiguous":                      "checkpoint.transition",
	"internal/machines/checkpoint_transition_ambiguous_disposal.go requestTransitionAmbiguousDisposal":     "checkpoint.transition",
	"internal/machines/checkpoint_transition_cancel.go cancelCheckpointTransition":                         "checkpoint.transition",
	"internal/machines/checkpoint_transition_cleanup.go requestTransitionCleanup":                          "checkpoint.transition",
	"internal/machines/checkpoint_transition_collect.go requestTransitionCollect":                          "checkpoint.transition",
	"internal/machines/checkpoint_transition_disposal.go requestTransitionDisposal":                        "checkpoint.transition",
	"internal/machines/checkpoint_transition_predecessor_disposal.go requestTransitionPredecessorDisposal": "checkpoint.transition",
	"internal/machines/checkpoint_transition_terminal.go requestTransitionTerminalRecovery":                "checkpoint.transition",
	"internal/machines/checkpoint_resume_retirement.go RetireCheckpointResume":                             "checkpoint.retire",
	"internal/machines/checkpoint_resume_disposal.go DisposeCheckpointResume":                              "checkpoint.dispose",
	"internal/machines/checkpoint_resume_disposal.go GetCheckpointResumeDisposal":                          "read: the disposal record",
	"internal/machines/checkpoint_damage.go checkpointDamagePage":                                          "read: the recorded damage diagnoses (CKP-10 S1; K9, no read auditing)",
	"internal/machines/checkpoint_ordinary_resume_cleanup.go CleanupOrdinaryResume":                        "checkpoint.dispose",
	"internal/machines/checkpoint_ordinary_resume_disposal.go DisposeOrdinaryResume":                       "checkpoint.dispose",
	"internal/machines/checkpoint_ordinary_recovery.go requestOrdinaryResumeRecovery":                      "checkpoint.repair",
	"internal/machines/checkpoint_ordinary_recovery_repair.go RequestOrdinaryResumeRecoveryRepair":         "checkpoint.repair",
	"internal/machines/checkpoint_ordinary_cleanup_repair.go RepairOrdinaryResumeCleanup":                  "checkpoint.repair",
	"internal/machines/checkpoint_ordinary_disposal_repair.go RepairOrdinaryResumeDisposal":                "checkpoint.repair",
	"internal/machines/checkpoint_suspend_residue_disposal.go DisposeCheckpointSuspendResidue":             "checkpoint.dispose",
	"internal/machines/checkpoint_suspend_residue_disposal.go GetCheckpointSuspendResidueDisposal":         "read: the R4 residue disposal record",

	"internal/machines/checkpoint_transition_preparation.go transitionPolicyFresh":           "recheck: the policy's approving administrator, at preparation and acceptance",
	"internal/machines/checkpoint_transition_terminal.go transitionRecoveryCurrent":          "recheck: the transition's issuer, before a recovery request",
	"internal/machines/checkpoint_transition_cleanup_delivery.go authorizeTransitionCleanup": "recheck: the cleanup's issuer, at node authorization",
	"internal/machines/checkpoint_transition_collect_delivery.go authorizeTransitionCollect": "recheck: the collection's issuer, at node authorization",
	"internal/machines/checkpoint_resume_retirement_delivery.go retirementIssuer":            "recheck: the retirement's issuer, at node delivery",
	"internal/machines/checkpoint_resume_disposal_delivery.go disposalFresh":                 "recheck: the disposal's issuer, at node delivery",
	"internal/machines/checkpoint_ordinary_resume_cleanup.go ordinaryCleanupIssuer":          "recheck: the cleanup's issuer, at node delivery",
	"internal/machines/checkpoint_ordinary_resume_disposal.go ordinaryDisposalIssuer":        "recheck: the disposal's issuer, at node delivery",
	"internal/machines/checkpoint_ordinary_recovery_delivery.go ordinaryRecoveryIssuer":      "recheck: the recovery's issuer, at node delivery",
	"internal/machines/checkpoint_ordinary_recovery_repair.go ordinaryRepairCurrent":         "recheck: the repair's issuer, at node delivery",
	"internal/machines/checkpoint_ordinary_cleanup_repair.go ordinaryCleanupRepairFresh":     "recheck: the repair's issuer, at node delivery",
	"internal/machines/checkpoint_ordinary_disposal_repair.go ordinaryDisposalRepairFresh":   "recheck: the repair's issuer, at node delivery",
	"internal/machines/checkpoint_suspend_residue_disposal.go suspendDisposalIssuer":         "recheck: the R4 residue disposal's issuer, at node delivery",
	"internal/enrollment/certificate_recovery.go RedeemCertificateRecovery":                  "certificate.recovery.redeem",

	"internal/enrollment/store.go Issue":                                                 "enrollment.ticket.issue",
	"internal/enrollment/store.go RevokeNode":                                            "node.revoke",
	"internal/enrollment/ticket_reconciliation.go ReconcileTicket":                       "enrollment.ticket.cancel",
	"internal/enrollment/ticket_cancellation.go CancelTicket":                            "enrollment.ticket.cancel",
	"internal/enrollment/artifact_policy.go ApproveArtifacts":                            "artifact_policy.create",
	"internal/enrollment/artifact_policy.go RevokeArtifactPolicy":                        "artifact_policy.revoke",
	"internal/enrollment/artifact_policy.go ListArtifactPolicies":                        "read: the policy list",
	"internal/enrollment/certificate_recovery.go IssueCertificateRecovery":               "certificate.recovery.issue",
	"internal/enrollment/certificate_recovery_cancellation.go CancelCertificateRecovery": "certificate.recovery.cancel",
	"internal/enrollment/node_ca_rotation.go beginRotation":                              "authority.node_ca.stage|authority.node_ca.cutover|authority.node_ca.cutover_exclusion|authority.node_ca.retire",
	"internal/enrollment/node_ca_rotation.go NodeCARotationStatus":                       "read: the rotation status",
	"internal/enrollment/node_pages.go listNodes":                                        "read: the node pages",
}

// adminPackages authorize through admin or directly check administrator status.
var adminPackages = []string{"internal/machines/", "internal/enrollment/", "internal/nodeteardown/"}

var (
	adminWriteSQL = regexp.MustCompile(`(?is)\bINSERT\s+INTO\b|\bUPDATE\s+[a-z_."]+\s+SET\b|\bDELETE\s+FROM\b|\bTRUNCATE\b`)
	adminLiteral  = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
)

// adminFunc is one function of an admin package, as the guard sees it.
type adminFunc struct {
	file     string
	admin    bool            // calls admin or directly checks the flag
	actor    bool            // has a parameter named actor
	literals map[string]bool // dotted string literals (candidate actions)
	writes   bool            // names SQL that writes
	calls    map[string]bool // functions and methods of the package it calls
}

// adminFuncs parses the non-test Go files of one package (path prefix to
// source) and returns its functions by name. Methods and functions share
// one name space, which is enough to follow the store's calls.
func adminFuncs(files map[string]string) (map[string][]*adminFunc, error) {
	fset := token.NewFileSet()
	out := map[string][]*adminFunc{}
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		f, err := parser.ParseFile(fset, path, files[path], 0)
		if err != nil {
			return nil, err
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			a := &adminFunc{file: path, literals: map[string]bool{}, calls: map[string]bool{}}
			for _, field := range fn.Type.Params.List {
				for _, n := range field.Names {
					a.actor = a.actor || n.Name == "actor"
				}
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.BasicLit:
					if x.Kind != token.STRING {
						return true
					}
					s, err := strconv.Unquote(x.Value)
					if err != nil {
						return true
					}
					if adminLiteral.MatchString(s) {
						a.literals[s] = true
					}
					a.writes = a.writes || adminWriteSQL.MatchString(s)
					// The admin helper's callers are checked individually.
					// Direct SQL and Go checks must also have their own entry.
					if fn.Name.Name != "admin" && adminFlag.MatchString(s) {
						a.admin = true
					}
				case *ast.KeyValueExpr:
					// Constructing authority in a literal does not read a selector.
					if key, ok := x.Key.(*ast.Ident); ok && adminFlag.MatchString(key.Name) {
						a.admin = true
					}
				case *ast.SelectorExpr:
					a.admin = a.admin || adminFlag.MatchString(x.Sel.Name)
				case *ast.CallExpr:
					switch c := x.Fun.(type) {
					case *ast.Ident:
						a.calls[c.Name] = true
						a.admin = a.admin || c.Name == "admin"
					case *ast.SelectorExpr:
						a.calls[c.Sel.Name] = true
					}
				}
				return true
			})
			out[fn.Name.Name] = append(out[fn.Name.Name], a)
		}
	}
	// Keep only calls into the package itself.
	for _, fns := range out {
		for _, a := range fns {
			for c := range a.calls {
				if _, ok := out[c]; !ok {
					delete(a.calls, c)
				}
			}
		}
	}
	return out, nil
}

// adminSiteProblems returns every administrator path of files that sites
// does not account for, and every entry of sites that no longer holds.
func adminSiteProblems(files map[string]string, sites map[string]string, prefixes []string) []string {
	var problems []string
	seen := map[string]bool{}
	for _, prefix := range prefixes {
		pkg := map[string]string{}
		for path, src := range files {
			if strings.HasPrefix(path, prefix) && !strings.Contains(strings.TrimPrefix(path, prefix), "/") {
				pkg[path] = src
			}
		}
		fns, err := adminFuncs(pkg)
		if err != nil {
			return []string{err.Error()}
		}
		for name, list := range fns {
			for _, a := range list {
				if !a.admin {
					continue
				}
				key := a.file + " " + name
				seen[key] = true
				want, ok := sites[key]
				if !ok {
					problems = append(problems, "unaudited administrator path "+key+": record an audit event, or add a read or recheck entry to adminSites")
					continue
				}
				problems = append(problems, adminSiteCheck(key, want, name, a, fns, files)...)
			}
		}
	}
	for key := range sites {
		if !seen[key] {
			problems = append(problems, "adminSites entry with no administrator path: "+key)
		}
	}
	sort.Strings(problems)
	return problems
}

func adminSiteCheck(key, want, name string, a *adminFunc, fns map[string][]*adminFunc, files map[string]string) []string {
	switch {
	case strings.HasPrefix(want, "read: "):
		if a.writes {
			return []string{key + " is mapped as a read but names SQL that writes"}
		}
		for c := range a.calls {
			for _, callee := range fns[c] {
				if callee.writes {
					return []string{key + " is mapped as a read but calls " + c + ", which names SQL that writes"}
				}
			}
		}
		return nil
	case strings.HasPrefix(want, "recheck: "):
		if a.actor {
			return []string{key + " is mapped as an issuer recheck but takes an actor: record the actor's action"}
		}
		return nil
	}
	// The functions that may name the action: this one and its callers and
	// callees within the package.
	near := []*adminFunc{a}
	for c := range a.calls {
		near = append(near, fns[c]...)
	}
	for caller, list := range fns {
		for _, f := range list {
			if f.calls[name] && caller != name {
				near = append(near, f)
			}
		}
	}
	var problems []string
	for _, action := range strings.Split(want, "|") {
		if _, ok := Actions[action]; !ok {
			problems = append(problems, key+" is mapped to unregistered action "+action)
			continue
		}
		recorded := false
		for _, f := range near {
			if f.literals[action] && strings.Contains(files[f.file], "audit.RecordAndCommit(") {
				recorded = true
			}
		}
		if !recorded {
			problems = append(problems, key+" is mapped to "+action+" but neither it nor a caller or callee records it")
		}
	}
	return problems
}

// TestAdministratorPathsAreAudited fails when a function authorizes a
// platform administrator without an audit event or an explicit read or
// recheck entry (design §2.2, §8: "no action without its event").
func TestAdministratorPathsAreAudited(t *testing.T) {
	files := productFiles(t)
	for _, p := range adminSiteProblems(files, adminSites, adminPackages) {
		t.Error(p)
	}
	audited := 0
	for _, v := range adminSites {
		if !strings.Contains(v, ": ") {
			audited++
		}
	}
	if audited < 40 {
		t.Errorf("%d audited administrator paths; the guard is not seeing the product", audited)
	}
}

// The guard catches a new administrator mutation without an event, a read
// entry that writes (itself or through a callee), a recheck that takes an
// actor, an action named but not recorded, and an action whose recorder is
// gone.
func TestAdministratorGuardCatchesUnauditedPaths(t *testing.T) {
	const head = "package machines\n\nimport \"context\"\n\n"
	for _, c := range []struct {
		name, src, entry, want string
	}{
		{"direct SQL mutation", "func (s *Store) Plan() { query(`SELECT platform_admin FROM auth_users`); exec(`DELETE FROM owners`) }", "read: a preview", "names SQL that writes"},
		{"direct Go mutation", "func (s *Store) Plan() { if current.PlatformAdmin { exec(`DELETE FROM owners`) } }", "read: a preview", "names SQL that writes"},
		{"new authority literal", "func (s *Store) Plan() { use(authority{PlatformAdmin: true}) }", "", "unaudited administrator path"},
		{"fixture that writes", "func (s *Store) Plan() { use(authority{PlatformAdmin: true}); exec(`DELETE FROM owners`) }", "read: a fixture", "names SQL that writes"},
		{"new flag check in known file", "func (s *Store) Plan() bool { return current.PlatformAdmin }", "", "unaudited administrator path"},
		{"new mutation", "func (s *Store) Drain(ctx context.Context, actor string) error {\n\tadmin(ctx, tx, actor)\n\ttx.Exec(`UPDATE node_capacities SET maintenance=true`)\n\treturn tx.Commit()\n}\n", "", "unaudited administrator path"},
		{"read that writes", "func (s *Store) Plan(ctx context.Context, actor string) error {\n\tadmin(ctx, tx, actor)\n\treturn write(ctx)\n}\nfunc write(ctx context.Context) error { return exec(`INSERT INTO x(a) VALUES(1)`) }\n", "read: a plan", "names SQL that writes"},
		{"read that writes itself", "func (s *Store) Plan(ctx context.Context, actor string) error {\n\tadmin(ctx, tx, actor)\n\treturn exec(`DELETE FROM x WHERE a=1`)\n}\n", "read: a plan", "names SQL that writes"},
		{"literal without a recorder", "func (s *Store) Cordon(ctx context.Context, actor string) error {\n\tadmin(ctx, tx, actor)\n\tlog(\"node.maintenance.set\")\n\treturn tx.Commit()\n}\n", "node.maintenance.set", "neither it nor a caller or callee records it"},
		{"recheck with an actor", "func (s *Store) Cordon(ctx context.Context, actor string) error {\n\treturn admin(ctx, tx, actor)\n}\n", "recheck: issuer", "takes an actor"},
		{"recorder gone", "func (s *Store) Cordon(ctx context.Context, actor string) error {\n\tadmin(ctx, tx, actor)\n\treturn tx.Commit()\n}\n", "node.maintenance.set", "neither it nor a caller or callee records it"},
		{"unregistered action", "func (s *Store) Cordon(ctx context.Context, actor string) error {\n\tadmin(ctx, tx, actor)\n\treturn audit.RecordAndCommit(ctx, tx, ev(\"node.cordon\"))\n}\n", "node.cordon", "unregistered action"},
	} {
		files := map[string]string{"internal/x/a.go": head + c.src}
		sites := map[string]string{}
		if c.entry != "" {
			for _, name := range []string{"Drain", "Plan", "Cordon"} {
				if strings.Contains(c.src, ") "+name+"(") {
					sites["internal/x/a.go "+name] = c.entry
				}
			}
		}
		problems := adminSiteProblems(files, sites, []string{"internal/x/"})
		if len(problems) != 1 || !strings.Contains(problems[0], c.want) {
			t.Errorf("%s: %q, want one problem containing %q", c.name, problems, c.want)
		}
	}
	// The recorded shape passes, and a stale entry fails.
	ok := "func (s *Store) Cordon(ctx context.Context, actor string) error {\n\tadmin(ctx, tx, actor)\n\treturn audit.RecordAndCommit(ctx, tx, ev(\"node.maintenance.set\"))\n}\n"
	files := map[string]string{"internal/x/a.go": head + ok}
	if p := adminSiteProblems(files, map[string]string{"internal/x/a.go Cordon": "node.maintenance.set"}, []string{"internal/x/"}); len(p) != 0 {
		t.Errorf("recorded path: %q", p)
	}
	if p := adminSiteProblems(files, map[string]string{"internal/x/a.go Cordon": "node.maintenance.set", "internal/x/a.go Gone": "read: x"}, []string{"internal/x/"}); len(p) != 1 || !strings.Contains(p[0], "no administrator path") {
		t.Errorf("stale entry: %q", p)
	}
}

// adminFlagFiles are the only product files that name the platform
// administrator flag: the SQL column platform_admin or the Go field or
// parameter PlatformAdmin, in any spelling. Every authorization of an
// administrator reads that flag, so a new file that names it is a new
// administrator check that might bypass the admin helpers and adminSites
// (for example a store query "... AND disabled_at IS NULL AND platform_admin",
// or a handler that tests principal.User.PlatformAdmin and calls a store
// method without admin). The machines and enrollment helpers are covered by
// adminSites; provisioning authorizes from the session token and records
// every change (user.create, user.disable, project.create, member.*); the
// local administrator recovery is a CLI writer that waits for the MAC secret
// (design §8, Q1). The other files read the flag without authorizing an
// action.
var adminFlagFiles = map[string]string{
	"internal/httpapi/upgrade_authorize.go":           "refuses non-administrators before buffering. The issuer independently checks the session and administrator under lock",
	"internal/machines/upgrade_authorize.go":          "canReviewUpgrade screens the session before the independent review, covered by adminSites",
	"internal/httpapi/teardown_approval.go":           "refuses non-administrators before buffering. The issuer rechecks both administrators at release",
	"internal/userclient/teardown_approval.go":        "checks the current session before submitting a detached signature. The server independently checks both sessions",
	"internal/machines/teardown_sessions.go":          "checks administrator status on each detached approval before disclosure",
	"internal/audit/upgrade_qualification.go":         "rejects a node qualification event that claims administrator status, after the maintenance plan authorizes the reader",
	"internal/machines/upgrade_heartbeat_login.go":    "checks current administrator status for login pairing. heartbeatOperator reauthorizes both writes",
	"internal/machines/upgrade_heartbeat_source.go":   "checks the observer session before constructing a review. heartbeatOperator reauthorizes both writes",
	"internal/machines/upgrade_heartbeat_reviewer.go": "locks the administrator and original session for both audited observation writes",
	"internal/httpapi/upgrade_heartbeat.go":           "refuses non-administrators before buffering. heartbeatOperator independently checks both audited writes",
	"internal/userclient/upgrade_coordinator.go":      "operator preflight checks the live session, the server independently authorizes each transaction",

	"internal/machines/teardown_installation_audit.go":       "offline enrollment history comparison, covered by adminSites",
	"internal/machines/teardown_inventory_paired_release.go": "read-only paired audit history, covered by adminSites",
	"internal/nodeteardown/inventory_paired_revalidation.go": "offline paired nonce review only, covered by adminSites",

	"internal/machines/teardown_inventory_handoff.go":         "read-only check of both approval recipients, covered by adminSites",
	"internal/nodeteardown/inventory_contract_integration.go": "integration-only simulated authority, covered by adminSites",

	"internal/machines/teardown_inventory_successor.go": "read-only review of the approved audit successor, covered by adminSites",
	"internal/machines/teardown_assignment_read.go":     "read-only assignment history, covered by adminSites",

	"internal/nodeteardown/inventory_revalidation.go": "offline nonce review only, covered by adminSites",
	"internal/nodeteardown/inventory_freshness.go":    "offline witness review only, covered by adminSites",
	"internal/machines/teardown_inventory.go":         "read-only owner review, covered by adminSites",
	"internal/nodeteardown/inventory_issuer.go":       "offline preview only, covered by adminSites",

	"internal/machines/store.go":            "admin, covered by adminSites",
	"internal/enrollment/store.go":          "admin, covered by adminSites",
	"internal/auth/provisioning.go":         "lockProvisionAdmin, every provisioning change is recorded; the flag of a disabled or listed user is read",
	"internal/auth/password.go":             "local administrator recovery, a CLI writer that waits for the MAC secret (Q1)",
	"internal/auth/auth.go":                 "bootstrap creates the first administrator (auth.bootstrap.redeem); login and sessions load the flag into the principal",
	"internal/auth/oidc.go":                 "OIDC login loads the flag and refuses an administrator by policy",
	"internal/authpolicy/policy.go":         "the authentication strength an administrator session needs",
	"internal/config/authpolicy.go":         "the configuration of that strength",
	"internal/httpapi/server.go":            "passes the session's flag to the password policy and to the recovery root pre-check",
	"internal/httpapi/oidc.go":              "the OIDC administrator strength check",
	"internal/httpapi/reboot_retirement.go": "refuses a non-administrator before buffering a root registration; the store re-checks with admin (adminSites RegisterRebootRoot)",
	"internal/httpapi/assets.go":            "the browser shows administrator controls; the server authorizes",
	"internal/userclient/client.go":         "the CLI decodes the session's flag",
	"internal/machines/audit_operator.go":   "marks an operator event as an administrator's",
	"internal/audit/actions.go":             "validates the upgrade event's platform_admin evidence only",
	"internal/audit/audit.go":               "the event's platform_admin column",
	"internal/audit/canonical.go":           "the event's platform_admin column",
	"internal/audit/upgrade_login.go":       "validates administrator status recorded at login for upgrade pairing",
	"internal/audit/upgrade_rollback.go":    "checks historical administrator status in signed rollback evidence without granting authority",
	"internal/audit/enrollment.go":          "checks the original event's platform_admin column after enrollment.admin authorizes reconciliation",
	"internal/audit/record.go":              "the event's platform_admin column",
	"internal/audit/verify.go":              "the event's platform_admin column",
	"internal/audit/schema.go":              "the event's platform_admin column (the insert statement)",
}

var adminFlag = regexp.MustCompile(`(?i)platform_?admin`)

// adminFlagProblems returns every file of files that names the administrator
// flag without an entry in known, and every entry that no longer names it.
func adminFlagProblems(files, known map[string]string) []string {
	var problems []string
	for path, src := range files {
		if !adminFlag.MatchString(src) {
			continue
		}
		if _, ok := known[path]; !ok {
			problems = append(problems, path+" names the platform administrator flag outside the known files; authorize through admin and adminSites, or add an adminFlagFiles entry")
		}
	}
	for path := range known {
		if !adminFlag.MatchString(files[path]) {
			problems = append(problems, "adminFlagFiles entry "+path+" no longer names the platform administrator flag")
		}
	}
	sort.Strings(problems)
	return problems
}

// TestPlatformAdminAuthorizationStaysInKnownHelpers fails when another file
// names the platform administrator flag, which could authorize an
// administrator outside the adminSites guard.
func TestPlatformAdminAuthorizationStaysInKnownHelpers(t *testing.T) {
	files := productFiles(t)
	// The cross-package test fixture cannot be a _test.go file. Its only
	// use of the flag must remain the integration-only synthetic input.
	fixture := files["internal/nodeteardown/inventory_contract_integration.go"]
	if !strings.HasPrefix(fixture, "//go:build integration\n\n") ||
		len(adminFlag.FindAllString(fixture, 2)) != 1 || !strings.Contains(fixture, "PlatformAdmin: true,") {
		t.Error("review inventory fixture build constraint and simulated administrator authority")
	}
	for _, p := range adminFlagProblems(files, adminFlagFiles) {
		t.Error(p)
	}
}

// The flag guard catches an administrator check in SQL in any clause order,
// and one made in Go on the session principal, in a file it does not know.
func TestPlatformAdminFlagGuardCatchesNewChecks(t *testing.T) {
	known := map[string]string{"internal/machines/store.go": "admin"}
	helper := "package machines\n\nconst q = `SELECT id FROM auth_users WHERE id=$1 AND platform_admin AND disabled_at IS NULL`\n"
	for name, src := range map[string]string{
		"SQL, flag last":   "package machines\n\nconst q = `SELECT 1 FROM auth_users WHERE id=$1 AND disabled_at IS NULL AND platform_admin FOR SHARE`\n",
		"SQL, compared":    "package machines\n\nconst q = `SELECT 1 FROM auth_users WHERE platform_admin=true AND id=$1`\n",
		"SQL, selected":    "package machines\n\nconst q = `SELECT platform_admin FROM auth_users WHERE id=$1`\n",
		"Go, on principal": "package httpapi\n\nfunc f(p auth.Principal) bool { return p.User.PlatformAdmin }\n",
		"Go, a parameter":  "package httpapi\n\nfunc f(platformAdmin bool) bool { return platformAdmin }\n",
	} {
		files := map[string]string{"internal/machines/store.go": helper, "internal/x/new.go": src}
		if p := adminFlagProblems(files, known); len(p) != 1 || !strings.Contains(p[0], "internal/x/new.go names the platform administrator flag") {
			t.Errorf("%s: %q", name, p)
		}
	}
	if p := adminFlagProblems(map[string]string{"internal/machines/store.go": helper}, known); len(p) != 0 {
		t.Errorf("known helper: %q", p)
	}
	if p := adminFlagProblems(map[string]string{"internal/machines/store.go": "package machines\n"}, known); len(p) != 1 || !strings.Contains(p[0], "no longer names") {
		t.Errorf("stale entry: %q", p)
	}
}
