//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

func TestCustomerApprovalRestore(t *testing.T) {
	checkCustomerApprovalRestore(t, nil)
}

func TestCustomerApprovalArchiveRestore(t *testing.T) {
	checkCustomerApprovalRestore(t, customerArchive(t, 1, 0))
}

func customerArchive(t *testing.T, sessions, browsers int64) func(context.Context, *sql.DB) func() *sql.DB {
	t.Helper()
	bin, url := os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN"), os.Getenv("SHAPEBOX_TEST_RESTORE_DATABASE_URL")
	if bin == "" || url == "" {
		t.Skip("requires PostgreSQL tools and a separate disposable restore server")
	}
	return func(ctx context.Context, db *sql.DB) func() *sql.DB {
		admin := openTarget(t, url)
		cluster := func(conn *sql.DB) string {
			t.Helper()
			var id string
			if err := conn.QueryRowContext(ctx, "SELECT system_identifier::text FROM pg_catalog.pg_control_system()").Scan(&id); err != nil {
				t.Fatal("cannot verify PostgreSQL cluster identity", err)
			}
			return id
		}
		if cluster(db) == cluster(admin) {
			t.Fatal("source and restore must use independent PostgreSQL clusters")
		}
		var schema string
		if err := db.QueryRowContext(ctx, "SELECT current_schema()").Scan(&schema); err != nil {
			t.Fatal(err)
		}
		cfg, _ := recoverySourceConfig(t, recoveryDir(t), schema)
		backup := filepath.Join(recoveryDir(t), "backup")
		if _, err := cprecovery.Backup(ctx, cprecovery.BackupOptions{Config: cfg, Output: backup, PostgresBin: bin}); err != nil {
			t.Fatal("preview backup", err)
		}
		return func() *sql.DB {
			target := newTarget(t, admin, url, schema, "https://restored.dr.test")
			r, err := cprecovery.Restore(ctx, cprecovery.RestoreOptions{
				Backup: backup, TargetConfigPath: target.configPath, PostgresBin: bin,
				Mode: cprecovery.ModeFenced, SourceExecutionKey: cprecovery.SourceExecutionKeyRetained,
			})
			if err != nil || !r.Completed || r.Fencing == nil || r.Fencing.RevokedSessions != sessions || r.Fencing.RevokedPreviewSession != browsers {
				t.Fatal("expected fenced restore with all fixture sessions revoked", err)
			}
			return openTarget(t, target.dsn)
		}
	}
}

func checkCustomerApprovalRestore(t *testing.T, backup func(context.Context, *sql.DB) func() *sql.DB) {
	t.Helper()
	sourceDB, sourceCtx := machinesDatabase(t)
	source := NewStore(sourceDB)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const dashboard, shared, origin = "https://example.com", "https://shared.example.net", "https://apps.example.org"
	project, ownerID, adminID := strings.Repeat("a", 32), strings.Repeat("1", 32), strings.Repeat("2", 32)
	installation := [32]byte{1}
	old := customerReservation{BindingID: strings.Repeat("3", 32), Generation: 1}
	assignment := customerPreviewFixtureAssignment(installation, dashboard, shared, project, origin, 0)
	commitment := assignment.commitment(old.BindingID)
	scope := previeworigin.CustomerScope{Installation: installation, Project: project, Binding: old.BindingID, Generation: 1, Origin: origin}

	// Keep the proof valid across withdrawal and restore.
	var now time.Time
	must(sourceDB.QueryRowContext(sourceCtx, "SELECT clock_timestamp()").Scan(&now))
	issued, expires := now.Unix()-1, now.Unix()+300
	name, value, hash, err := previeworigin.IssueControlProof(dashboard, scope, issued, expires)
	must(err)
	answer := previeworigin.TXTObservation{Name: name, Values: []string{value}, Authoritative: true, ObservedAt: issued}
	receipt, err := previeworigin.CompareControlProof(dashboard, scope, issued, expires, hash, answer, issued)
	must(err)
	seed := func(c context.Context, db *sql.DB) auth.Principal {
		t.Helper()
		exec := func(query string, args ...any) { t.Helper(); _, err := db.ExecContext(c, query, args...); must(err) }
		exec("INSERT INTO projects(id,name) VALUES($1,'A')", project)
		exec("INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES ($1,'owner@example.test','unused',false),($2,'admin@example.test','unused',true)", ownerID, adminID)
		exec("INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,'owner')", project, ownerID)
		exec("INSERT INTO preview_customer_sites(registration,project_id,installation) VALUES($1,$2,$3)", assignment.Registration, project, installation[:])
		exec(`INSERT INTO preview_customer_reservations
 (binding_id,project_id,installation,registration,generation,origin,actor_id,assignment_hash,created_at)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, old.BindingID, project, installation[:], assignment.Registration, old.Generation, origin, ownerID, commitment[:], time.Unix(issued, 0))
		exec(`INSERT INTO preview_customer_challenges(binding_id,actor_id,issued_at,expires_at,challenge_hash)
 VALUES($1,$2,$3,$4,$5)`, old.BindingID, adminID, issued, expires, hash[:])
		exec(`INSERT INTO preview_customer_proofs(binding_id,actor_id,observed_at,verified_at,receipt_digest,issued_at,expires_at)
 VALUES($1,$2,$3,$3,$4,$3,$5)`, old.BindingID, adminID, issued, receipt[:], expires)
		admin := terminalTestPrincipal(t, db, c, adminID)
		admin.User.PlatformAdmin = true
		return admin
	}
	sourceAdmin := seed(sourceCtx, sourceDB)
	pub, key, err := ed25519.GenerateKey(nil)
	must(err)
	defer clear(key)
	sign := func(_ context.Context, msg []byte) ([]byte, error) { return ed25519.Sign(key, msg), nil }
	oldReview := fixedCustomerReview(installation, project, old, assignment)
	var floor int64
	var originalNonce [32]byte
	fetched := false
	authority := customerAuthority{Key: [32]byte(pub), Fetch: func(c context.Context, nonce [32]byte) (customerApproval, []byte, error) {
		if nonce == [32]byte{} || nonce == originalNonce {
			t.Fatal("expected a fresh operator challenge")
		}
		fetched = true
		if floor == 0 {
			originalNonce = nonce
			return oldReview.answerCustomerApproval(c, receipt, floor, nonce, sign)
		}
		return oldReview.answerCustomerApproval(c, receipt, floor, nonce, func(context.Context, []byte) ([]byte, error) {
			t.Fatal("withdrawn generation reached signer")
			return nil, nil
		})
	}}
	if !source.customerProofCurrent(sourceCtx, authority, assignment, old, receipt, project, origin, old.Generation) || !fetched {
		t.Fatal("operator did not approve the current proof before backup")
	}

	var restore func() *sql.DB
	var admin auth.Principal
	var backupDB *sql.DB
	ctx := sourceCtx
	if backup == nil {
		backupDB, ctx = machinesDatabase(t)
		admin = seed(ctx, backupDB)
	} else {
		restore = backup(sourceCtx, sourceDB)
	}
	request := func(c context.Context, p auth.Principal) context.Context {
		return audit.WithRequest(c, audit.Request{UserID: p.User.ID, AuthnMethod: audit.AuthnSession, AuthSessionID: p.SessionID})
	}
	if !source.customerProofMatches(sourceCtx, assignment, old, receipt, project, origin, old.Generation) {
		t.Fatal("original proof unavailable before withdrawal")
	}
	must(source.withdrawCustomerPreview(request(sourceCtx, sourceAdmin), sourceAdmin, installation, project, old, "revoked"))
	// Retain the withdrawal independently before restoring the old SQL state.
	floor = old.Generation
	if restore != nil {
		backupDB = restore()
		var revoked bool
		must(backupDB.QueryRowContext(ctx, "SELECT revoked_at IS NOT NULL FROM auth_sessions WHERE id=$1", sourceAdmin.SessionID).Scan(&revoked))
		if !revoked {
			t.Fatal("restored administrator session remains active")
		}
		if err := NewStore(backupDB).withdrawCustomerPreview(request(ctx, sourceAdmin), sourceAdmin, installation, project, old, "revoked"); !errors.Is(err, ErrUnauthorized) {
			t.Fatal("copied session must not authorize reconciliation", err)
		}
		admin = terminalTestPrincipal(t, backupDB, ctx, adminID)
		admin.User.PlatformAdmin = true
	}
	restored := NewStore(backupDB)
	if source.customerProofMatches(sourceCtx, assignment, old, receipt, project, origin, old.Generation) ||
		!restored.customerProofMatches(ctx, assignment, old, receipt, project, origin, old.Generation) {
		t.Fatal("expected the backup alone to retain the withdrawn proof")
	}

	fetched = false
	local := authority
	local.MinimumInvalidThrough = floor
	if restored.customerProofCurrent(ctx, local, assignment, old, receipt, project, origin, old.Generation) || fetched {
		t.Fatal("local generation floor must refuse before operator lookup")
	}
	if restored.customerProofCurrent(ctx, authority, assignment, old, receipt, project, origin, old.Generation) || !fetched {
		t.Fatal("external withdrawal floor must exclude the backup generation")
	}

	// A matching record pin and proof in the restored database cannot
	// substitute for a fresh approval from outside the backup.
	record := func(a customerPreviewAssignment, b customerReservation, receipt [32]byte) ([]byte, [32]byte) {
		t.Helper()
		a.Expires = a.Expires.UTC()
		raw, err := json.Marshal(customerPreviewRecord{Version: 1, Assignment: a, BindingID: b.BindingID, Receipt: receipt})
		must(err)
		return raw, sha256.Sum256(raw)
	}
	stale, stalePin := record(assignment, old, receipt)
	fetched = false
	if loaded, err := restored.loadCustomerPreview(ctx, scope, dashboard, shared, authority, stale, stalePin); !errors.Is(err, ErrConflict) || loaded != nil || !fetched {
		t.Fatal("backup record escaped the external withdrawal floor", err)
	}

	// Reconcile the withdrawal and obtain another binding and proof through
	// the normal write paths, using a synthetic authoritative TXT answer.
	must(restored.withdrawCustomerPreview(request(ctx, admin), admin, installation, project, old, "revoked"))
	owner := terminalTestPrincipal(t, backupDB, ctx, ownerID)
	a := customerPreviewFixtureAssignment(installation, dashboard, shared, project, origin, old.Generation)
	b, err := restored.reserveCustomerPreview(request(ctx, owner), owner, installation, dashboard, shared, project, origin, old.Generation, a)
	must(err)
	challenge, err := restored.issueCustomerProof(request(ctx, admin), admin, installation, dashboard, shared, project, b, a, 300)
	must(err)
	fresh, err := restored.observeCustomerProof(request(ctx, admin), admin, installation, dashboard, shared, project, b, a, func(context.Context, string) (string, error) { return challenge.Value, nil })
	must(err)
	if b.Generation <= floor || b.BindingID == old.BindingID || fresh == receipt {
		t.Fatal("reconciliation reused withdrawn evidence")
	}
	current := func(c context.Context, authz customerAuthority) bool {
		return restored.customerProofCurrent(c, authz, a, b, fresh, project, origin, b.Generation)
	}
	review := fixedCustomerReview(installation, project, b, a)
	var recorded [32]byte
	var signature []byte
	var decision customerApproval
	authority.Fetch = func(c context.Context, nonce [32]byte) (customerApproval, []byte, error) {
		recorded = nonce
		p, sig, err := review.answerCustomerApproval(c, fresh, floor, nonce, sign)
		signature, decision = sig, p
		return p, sig, err
	}
	if !current(ctx, authority) || decision.InvalidThrough != floor || recorded == [32]byte{} || len(signature) != ed25519.SignatureSize {
		t.Fatal("fresh reconciled approval refused")
	}
	unknown, other, err := ed25519.GenerateKey(nil)
	must(err)
	defer clear(other)
	for _, name := range []string{"signature", "nonce replay", "unknown signer", "denied", "unavailable", "signed error", "installation", "project", "binding", "generation", "assignment", "receipt", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			c, cancel := context.WithCancel(ctx)
			defer cancel()
			test := customerAuthority{Key: authority.Key}
			if name == "unknown signer" {
				test.Key = [32]byte(unknown)
			}
			called := false
			test.Fetch = func(_ context.Context, nonce [32]byte) (customerApproval, []byte, error) {
				called = true
				if nonce == recorded || nonce == [32]byte{} {
					t.Fatal("missing fresh approval challenge")
				}
				p := decision
				switch name {
				case "nonce replay":
					return p, signature, nil
				case "denied":
					return p, nil, ErrUnauthorized
				case "unavailable":
					return p, nil, errors.New("authority unavailable")
				case "installation":
					p.Installation[1] ^= 1
				case "project":
					p.Project = strings.Repeat("b", 32)
				case "binding":
					p.BindingID = old.BindingID
				case "generation":
					p.Generation++
				case "assignment":
					p.Assignment = commitment
				case "receipt":
					p.Receipt = receipt
				case "cancelled":
					cancel()
				}
				msg, err := p.message(nonce)
				if err != nil {
					t.Fatal("expected a well-formed approval", err)
				}
				sig := ed25519.Sign(key, msg)
				if name == "signed error" {
					return p, sig, errors.New("approval delivery failed")
				}
				if name == "signature" {
					sig[0] ^= 1
				}
				return p, sig, nil
			}
			if current(c, test) || !called {
				t.Fatal("proof check must consult and reject the supplied authority response")
			}
		})
	}

	// Reload the reconciled record with an independently retained floor.
	// Even a successful earlier proof check cannot supply this challenge.
	freshScope := scope
	freshScope.Binding, freshScope.Generation = b.BindingID, uint64(b.Generation)
	raw, pin := record(a, b, fresh)
	retained := authority
	retained.MinimumInvalidThrough = floor
	fetches := 0
	fetch := retained.Fetch
	retained.Fetch = func(c context.Context, nonce [32]byte) (customerApproval, []byte, error) {
		fetches++
		return fetch(c, nonce)
	}
	previous := recorded
	loaded, err := restored.loadCustomerPreview(ctx, freshScope, dashboard, shared, retained, raw, pin)
	must(err)
	if !loaded.UsesStore(restored) || loaded.proof.reservation != b || loaded.proof.receipt != fresh ||
		loaded.proof.assignment.commitment(b.BindingID) != a.commitment(b.BindingID) ||
		loaded.authority.MinimumInvalidThrough != floor || recorded == previous || recorded == ([32]byte{}) {
		t.Fatal("reloaded preview lost its binding, receipt, floor or fresh challenge")
	}
	loadedCurrent := func() bool {
		a, b := loaded.proof.assignment, loaded.proof.reservation
		return loaded.store.customerProofCurrent(ctx, loaded.authority, a, b, loaded.proof.receipt, a.Project, a.Origin, b.Generation)
	}
	previous = recorded
	if !loadedCurrent() || fetches != 2 || recorded == previous || recorded == ([32]byte{}) {
		t.Fatal("loaded preview did not obtain a new approval", fetches)
	}
	for _, failure := range []string{"stale_floor", "replay", "unavailable", "cancelled", "signed_error"} {
		t.Run("reload_"+failure, func(t *testing.T) {
			check, cancel := context.WithCancel(ctx)
			defer cancel()
			test := retained
			called := false
			test.Fetch = func(c context.Context, nonce [32]byte) (customerApproval, []byte, error) {
				if nonce == recorded || nonce == ([32]byte{}) {
					t.Fatal("reload reused the approval challenge")
				}
				called = true
				switch failure {
				case "cancelled", "signed_error":
					p, sig, err := review.answerCustomerApproval(c, fresh, floor, nonce, sign)
					if err != nil || len(sig) != ed25519.SignatureSize {
						t.Fatal("expected a signed reload response", err)
					}
					if failure == "signed_error" {
						return p, sig, errors.New("reload approval delivery failed")
					}
					cancel()
					return p, sig, nil
				case "replay":
					return decision, signature, nil
				case "unavailable":
					return customerApproval{}, nil, errors.New("authority unavailable")
				default:
					p, sig, err := review.answerCustomerApproval(c, fresh, floor-1, nonce, sign)
					if err != nil || p.InvalidThrough != floor-1 {
						t.Fatal("expected a signed decision below the retained floor", err)
					}
					return p, sig, nil
				}
			}
			if got, err := restored.loadCustomerPreview(check, freshScope, dashboard, shared, test, raw, pin); !errors.Is(err, ErrConflict) || got != nil || !called {
				t.Fatal("reload must consult and refuse the supplied authority response", err)
			}
		})
	}

	// Recompute the file pin so the stored assignment commitment must
	// distinguish an otherwise identical operator deadline.
	changed := a
	changed.Expires = changed.Expires.Add(time.Nanosecond)
	altered, alteredPin := record(changed, b, fresh)
	decoded, err := decodeCustomerPreviewRecord(freshScope, dashboard, shared, altered, alteredPin)
	must(err)
	if alteredPin == pin || !decoded.assignment.Expires.Equal(changed.Expires) {
		t.Fatal("record did not preserve the changed expiry")
	}
	before := recorded
	if got, err := restored.loadCustomerPreview(ctx, freshScope, dashboard, shared, retained, altered, alteredPin); !errors.Is(err, ErrConflict) || got != nil || recorded != before {
		t.Fatal("changed expiry should fail before contacting the authority", err)
	}

	// A valid signed response must lose to a withdrawal committed while
	// waiting for it. No transaction may span the call to the operator.
	withdrew := false
	authority.Fetch = func(c context.Context, nonce [32]byte) (customerApproval, []byte, error) {
		if backupDB.Stats().InUse != 0 {
			t.Fatal("database connection held during approval")
		}
		p, sig, err := review.answerCustomerApproval(c, fresh, floor, nonce, sign)
		must(err)
		must(restored.withdrawCustomerPreview(request(c, admin), admin, installation, project, b, "revoked"))
		must(c.Err())
		withdrew = true
		return p, sig, nil
	}
	if got, err := restored.loadCustomerPreview(ctx, freshScope, dashboard, shared, authority, raw, pin); !errors.Is(err, ErrConflict) || got != nil || !withdrew || restored.customerProofMatches(ctx, a, b, fresh, project, origin, b.Generation) {
		t.Fatal("withdrawal during approval must prevent disclosure")
	}
	// The previously loaded handle still has a working operator. SQL must
	// reject its withdrawn proof before another challenge leaves the store.
	if loadedCurrent() || fetches != 2 || ctx.Err() != nil {
		t.Fatal("loaded preview survived withdrawal or contacted the operator", fetches, ctx.Err())
	}
}
