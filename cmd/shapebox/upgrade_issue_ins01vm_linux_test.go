//go:build linux && integration && ins01vm

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/httpapi"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/migrations"
	"golang.org/x/sys/unix"
)

const ins01Origin = "https://127.0.0.1:17443"

// This test never serves an endpoint. Only the disposable VM's local
// session and execution key are used. No publisher key or grant leaves it.
func TestINS01VMFirstAuthorization(t *testing.T) {
	ctx, p, path, agent, generation := ins01VMServicePins(t)
	if os.Getenv("SHAPEBOX_INS01_VM_ISSUE") != "isolated-issuer-v1" || p.Snapshot.DataDir != "/var/lib/shapebox" {
		t.Fatal("requires a fresh isolated issuer fixture")
	}
	pair := os.Getenv("SHAPEBOX_INS01_PAIR_SHA256")
	complete := os.Getenv("SHAPEBOX_INS01_COMPLETION_SHA256")
	enrollment := ins01VMEnrollment(t, pair, generation)
	ownerMode := os.Getenv("SHAPEBOX_INS01_VM_OWNER_REVIEW")
	eligible := ownerMode == "eligible-proposal-v1"
	if !ins01PairMode(ownerMode) {
		t.Fatal("issue failed at pair-mode")
	}
	probeThawed := ownerMode == "thawed-snapshot-v1"
	closeAdmission := ownerMode == "stop-admission-v1" || probeThawed
	stageTarget := ownerMode == "stage-target-v1" || closeAdmission
	retain := ownerMode == "retain-intent-v1" || stageTarget
	spendJournal := ownerMode == "spend-journal-v1" || retain
	compareJournal := ownerMode == "compare-journal-v2" || spendJournal
	bindSource := ownerMode == "reserve-source-v1" || compareJournal
	reserve := ownerMode == "reserve-intent-v1" || bindSource
	if ownerMode != "" && (ownerMode != "inspect-v1" && !eligible && !reserve || enrollment.CycleApproval == "") {
		t.Fatal("issue failed at owner-mode")
	}
	if step, err := serviceinstall.CheckINS01VMHelper(ctx, p, agent, generation); err != nil || step != "" {
		t.Fatal("issue failed at helper-prior")
	}
	// The separate approval covers the user, class, exact request key
	// digest and target, but contains no cookie or raw request key.
	var approved struct {
		Actor, Class, KeySHA256, TargetPolicySHA256 string
		Proposal                                    machines.UpgradeAuthorizationInput
	}
	raw := []byte(os.Getenv("SHAPEBOX_INS01_GRANT_REVIEW"))
	if len(raw) == 0 || len(raw) > 2048 || ins01Digest(raw) != os.Getenv("SHAPEBOX_INS01_GRANT_REVIEW_SHA256") || json.Unmarshal(raw, &approved) != nil {
		t.Fatal("issue failed at review")
	}
	// A separate opt-in pins the reviewed request to this installation.
	// Never infer consent from the presence of the test owner alone.
	permit := os.Getenv("SHAPEBOX_INS01_VM_RESERVE_SHA256")
	if !ins01ReservationApproved(ownerMode, permit, pair, complete, generation, ins01Digest(raw)) {
		t.Fatal("issue failed at reservation-mode")
	}
	canonical, err := json.Marshal(approved)
	q := approved.Proposal
	if err != nil || !bytes.Equal(raw, canonical) || approved.Class != "ii" || len(approved.TargetPolicySHA256) != 64 ||
		q.NodeID != enrollment.Node || q.GenerationSHA256 != generation || q.InstallSHA256 != complete || q.ValiditySeconds != 600 {
		t.Fatal("issue failed at proposal")
	}
	cfg, err := config.Load("/etc/shapebox-input/server.json")
	if err != nil || cfg.DevLoopback || cfg.ExternalOrigin != ins01Origin || cfg.Listen != "127.0.0.1:17443" ||
		cfg.AuthenticationPolicy != nil || len(cfg.ExecutionRetiredPublicKeys) != 0 || cfg.RecoveryReceiptFile != "" || cfg.RecoveryReceiptSHA256 != "" ||
		cfg.DatabaseRuntimeRole != "root" || cfg.DatabaseURLFile != "/etc/shapebox-input/database.url" ||
		cfg.ExecutionSigningKeyFile != "/etc/shapebox-input/execution-key.pem" || cfg.MigrationDatabaseURLFile != "/opt/ins01-owner/db.url" {
		t.Fatal("issue failed at configuration")
	}
	if _, err := os.Lstat(cfg.MigrationDatabaseURLFile); !os.IsNotExist(err) {
		t.Fatal("issue failed at owner")
	}
	// Require an anonymous pipe. Never put credentials into argv, the
	// test environment, a file in the release tree, or diagnostics.
	info, err := os.Stdin.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatal("issue failed at pipe")
	}
	buf, err := io.ReadAll(io.LimitReader(os.Stdin, 4097))
	defer clear(buf)
	var control struct{ Session, CSRF, Actor, Policy, Manifest, RequestKey string }
	if err != nil || len(buf) > 4096 || json.Unmarshal(buf, &control) != nil || control.Session == "" ||
		control.CSRF != auth.CSRF(control.Session) || len(control.RequestKey) != 32 || len(control.Manifest) != 64 {
		t.Fatal("issue failed at session")
	}
	db, err := sql.Open("pgx", "postgresql:///sbins?host=%2Fvar%2Frun%2Fpostgresql&user=root&sslmode=disable&application_name=ins01vm_issue")
	if err != nil {
		t.Fatal("issue failed at database")
	}
	defer db.Close()
	if migrations.Version != 118 || migrations.CheckRuntimeRole(ctx, db, "root") != nil || migrations.Verify(ctx, db) != nil {
		t.Fatal("issue failed at role")
	}
	floor, err := migrations.ReadSecurityFloor(ctx, db)
	if err != nil || floor.Floor != 0 {
		t.Fatal("issue failed at floor")
	}
	schema, err := audit.SessionSchema(ctx, db)
	if err != nil {
		t.Fatal("issue failed at audit")
	}
	audit.Configure(audit.Recorder{Schema: schema, LockTimeout: 8 * time.Second})
	key, err := config.ReadSecret(cfg.ExecutionSigningKeyFile)
	if err != nil {
		t.Fatal("issue failed at signing-key")
	}
	signer, err := executiongrant.NewSigner(key)
	clear(key)
	if err != nil {
		t.Fatal("issue failed at execution")
	}
	store, err := machines.NewStoreWithExecutionKeys(db, signer, nil)
	if err != nil {
		t.Fatal("issue failed at store")
	}
	svc := auth.NewService(db)
	principal, err := svc.Authenticate(ctx, control.Session)
	if err != nil || !principal.User.PlatformAdmin || principal.User.ID != control.Actor || principal.User.ID != approved.Actor || principal.User.Email != "ins01-operator@example.test" ||
		principal.SessionID == "" || !time.Now().Before(principal.ExpiresAt) {
		t.Fatal("issue failed at principal")
	}
	cfg.AuthenticationPolicy = &config.AuthenticationPolicyConfig{MaxAuthAgeSeconds: 600}
	h := &ins01VMIssuer{ctx: ctx, db: db, actor: approved.Actor, enrollment: enrollment, policy: q.PolicyID, target: approved.TargetPolicySHA256, session: control.Session, csrf: control.CSRF, data: p.Snapshot.DataDir}
	h.handler, err = httpapi.NewWithUpgradeAuthorization(svc, cfg, store, h.actor, h.source)
	if err != nil {
		t.Fatal("issue failed at handler")
	}
	requested := machines.UpgradeAuthorizationInput{NodeID: enrollment.Node, InstallSHA256: complete, GenerationSHA256: generation, ManifestSHA256: control.Manifest, PolicyID: control.Policy, ValiditySeconds: 600}
	h.path = "/v1/nodes/" + q.NodeID + "/upgrade-authorize"
	h.body, err = json.Marshal(machines.UpgradeAuthorizationRequest{Key: control.RequestKey, Class: "ii", UpgradeAuthorizationInput: requested})
	bad := enrollment
	bad.Fingerprint[0] ^= 1
	if err != nil || !h.empty() || !h.current(ctx, enrollment) || h.current(ctx, bad) {
		t.Fatal("issue failed at prior")
	}
	if requested != q || ins01Digest([]byte(control.RequestKey)) != approved.KeySHA256 || !h.rejectChangedRequest(q, approved.KeySHA256) {
		t.Fatal("issue failed at request-drift")
	}
	test := serviceinstall.INS01VMGrant{Actor: h.actor, KeySHA256: approved.KeySHA256, Proposal: q, CancelAtAudit: true, Submit: h.submit}
	if why := serviceinstall.CheckINS01VMGrant(ctx, p, path, pair, complete, enrollment, test); why != "" {
		t.Fatalf("audit wait failed at %s %s", why, h.failure)
	}
	if !h.empty() || !h.blocked || h.calls != 2 || len(h.raw) != 0 {
		t.Fatal("issue failed at cancellation")
	}
	test.CancelAtAudit = false
	if why := serviceinstall.CheckINS01VMGrant(ctx, p, path, pair, complete, enrollment, test); why != "" {
		t.Fatalf("issue failed at %s %s", why, h.failure)
	}
	if h.calls != 3 || len(h.raw) == 0 || h.prior.PublicKey != signer.PublicKey() || h.prior.InstallSHA256 != complete ||
		!h.replay(q, test.KeySHA256, principal.SessionID) || !h.current(ctx, enrollment) {
		t.Fatalf("issue failed at replay %s", h.failure)
	}
	if step, err := serviceinstall.CheckINS01VMHelper(ctx, p, agent, generation); err != nil || step != "" {
		t.Fatalf("issue failed at helper %s", step)
	}
	// Same single issuance and replay. The new reader can only retrieve
	// committed history and never receives the execution signer or session.
	step, finish := context.WithTimeout(ctx, 25*time.Second)
	defer finish()
	prior := h.prior
	echo := serviceinstall.INS01VMReceipt{
		Actor: approved.Actor, KeySHA256: approved.KeySHA256, Proposal: q, Prior: prior, Reply: string(h.raw),
		Read: func(readCtx context.Context) ([]string, error) {
			return machines.ReadUpgradeIssuerSnapshot(readCtx, db, "root", schema, q.NodeID, complete, prior.PublicKey)
		},
	}
	if ownerMode != "" && !eligible {
		echo.ReserveIntent = reserve
		echo.BindSource = bindSource
		echo.CompareJournal = compareJournal
		echo.SpendJournal = spendJournal
		echo.RetainIntent = retain
		echo.StageTarget = stageTarget
		// Simulate an independent owner lifetime beyond the 25s review.
		var end context.CancelFunc
		until := time.Now().Add(2 * time.Minute)
		if deadline, ok := t.Deadline(); ok && deadline.Before(until) {
			until = deadline
		}
		echo.OwnerReview, end = context.WithDeadline(t.Context(), until)
		defer end()
	}
	var why string
	if closeAdmission {
		receipt, report := serviceinstall.WithINS01VMStopMetrics(step, os.Getenv("SHAPEBOX_INS01_VM_STOP_METRICS"))
		if report != nil {
			t.Cleanup(func() {
				if line := report(); line != "" {
					t.Log(line)
				}
			})
		}
		check := serviceinstall.CheckINS01VMStopReceipt
		if probeThawed {
			check = serviceinstall.CheckINS01VMThawedReceipt
		}
		why = check(receipt, p, path, pair, complete, enrollment, echo, ins01Digest(raw), permit)
	} else {
		why = serviceinstall.CheckINS01VMReceipt(step, p, path, pair, complete, enrollment, echo)
	}
	if why != "" {
		t.Fatalf("issue failed at %s", why)
	}
	if h.calls != 4 || h.review != nil || !h.current(step, enrollment) || step.Err() != nil {
		t.Fatal("issue failed at echo-continuity")
	}
	if eligible {
		t.Log("verified ordinary launch scope and rollback eligibility, no reservation or service change")
		return
	}
	if closeAdmission {
		t.Log("verified admission closure and four owner records, original helper running and original node stopped")
		if probeThawed {
			t.Log("verified stopped-node helper snapshot and workspace checks before freeze")
		}
		return
	}
	if stageTarget {
		t.Log("signed target staged and independently read back, original services running and admission unchanged")
		return
	}
	if retain {
		t.Log("retained first intent verified under new owner and DATA locks, no target or service change")
		return
	}
	if enrollment.CycleApproval != "" {
		t.Log("locked proposal checked, changed journal and document refused, no admission")
	}
	if spendJournal {
		t.Log("journal claim spent once, replay and probe refused, no custody request or journal write")
	} else if compareJournal {
		t.Log("occupied source and separate publish and recovery permissions compared, drift and replay refused, no custody request or journal write")
	} else if bindSource {
		t.Log("owner reservation and live fleet binding verified, drift and replay refused, no journal")
	} else if reserve {
		t.Log("owner reservation verified, replay refused, no journal")
	} else if echo.OwnerReview != nil {
		t.Log("owner challenges checked, slot vacant, no admission")
	}
}

// Prevent an eligible fixture from entering any of the writer modes,
// even if built with additional tags and given a separate writer permit.
func ins01PairMode(mode string) bool {
	return (mode == "eligible-proposal-v1") == serviceinstall.INS01EligiblePair
}

// Pin the choice of rehearsal before the first database write. A test
// reservation on its own cannot opt in to any additional check.
func ins01ReservationApproved(mode, permit, pair, complete, generation, review string) bool {
	var domain string
	switch mode {
	case "", "inspect-v1":
		return permit == ""
	case "reserve-intent-v1":
		domain = "shapebox/ins01-reserve-intent-test/v1"
	case "reserve-source-v1":
		domain = "shapebox/ins01-reserve-source-test/v1"
	case "compare-journal-v2":
		domain = "shapebox/ins01-compare-journal-test/v2"
	case "eligible-proposal-v1":
		if !serviceinstall.INS01EligiblePair {
			return false
		}
		domain = "shapebox/ins01-eligible-proposal-test/v1"
	case "thawed-snapshot-v1":
		if !serviceinstall.INS01SnapshotEnabled {
			return false
		}
		domain = "shapebox/ins01-thawed-snapshot-test/v1"
	case "stop-admission-v1":
		if !serviceinstall.INS01StopEnabled {
			return false
		}
		domain = "shapebox/ins01-stop-admission-test/v1"
	case "stage-target-v1":
		if !serviceinstall.INS01StageEnabled {
			return false
		}
		domain = "shapebox/ins01-stage-target-test/v1"
	case "retain-intent-v1":
		if !serviceinstall.INS01WriterEnabled {
			return false
		}
		domain = "shapebox/ins01-retain-intent-test/v1"
	case "spend-journal-v1":
		domain = "shapebox/ins01-spend-journal-test/v1"
	default:
		return false
	}
	for _, pin := range []string{pair, complete, generation, review} {
		b, err := hex.DecodeString(pin)
		if err != nil || len(b) != sha256.Size || hex.EncodeToString(b) != pin || pin == strings.Repeat("0", 64) {
			return false
		}
	}
	return permit == ins01Digest([]byte(domain+"\x00"+pair+complete+generation+review))
}

func TestINS01VMStopMetricsOptIn(t *testing.T) {
	ctx := t.Context()
	for _, mode := range []string{"", "1", "stop-admission-v1", "elapsed-v1"} {
		step, report := serviceinstall.WithINS01VMStopMetrics(ctx, mode)
		if mode != "elapsed-v1" || !serviceinstall.INS01StopEnabled {
			if step != ctx || report != nil {
				t.Fatal("enabled timing outside the isolated stop opt-in")
			}
		} else if report == nil || report() != "" || step.Done() != ctx.Done() {
			t.Fatal("timing changed cancellation or reported an unstarted receipt")
		}
	}
}

func TestINS01VMStopPermission(t *testing.T) {
	a, b, c, d := ins01Digest([]byte("pair")), ins01Digest([]byte("install")), ins01Digest([]byte("generation")), ins01Digest([]byte("review"))
	const mode = "stop-admission-v1"
	stop := ins01Digest([]byte("shapebox/ins01-stop-admission-test/v1\x00" + a + b + c + d))
	if ins01ReservationApproved(mode, stop, a, b, c, d) != serviceinstall.INS01StopEnabled ||
		ins01ReservationApproved(mode, "", a, b, c, d) || ins01ReservationApproved("", stop, a, b, c, d) ||
		ins01ReservationApproved("inspect-v1", stop, a, b, c, d) {
		t.Fatal("wrong stop authority")
	}
	for previous, domain := range map[string]string{
		"reserve-intent-v1":  "reserve-intent-test/v1",
		"reserve-source-v1":  "reserve-source-test/v1",
		"compare-journal-v2": "compare-journal-test/v2",
		"spend-journal-v1":   "spend-journal-test/v1",
		"retain-intent-v1":   "retain-intent-test/v1",
		"stage-target-v1":    "stage-target-test/v1",
	} {
		prior := ins01Digest([]byte("shapebox/ins01-" + domain + "\x00" + a + b + c + d))
		if ins01ReservationApproved(mode, prior, a, b, c, d) ||
			ins01ReservationApproved(previous, stop, a, b, c, d) {
			t.Fatal("accepted a decision for a different action")
		}
	}
	for _, changed := range [][4]string{{d, b, c, d}, {a, d, c, d}, {a, b, d, d}, {a, b, c, a}, {a[:63], a[63:] + b, c, d}} {
		if ins01ReservationApproved(mode, stop, changed[0], changed[1], changed[2], changed[3]) {
			t.Fatal("accepted a changed stop subject")
		}
	}
}

func TestINS01VMEligiblePermission(t *testing.T) {
	a, b, c, d := ins01Digest([]byte("pair")), ins01Digest([]byte("install")), ins01Digest([]byte("generation")), ins01Digest([]byte("review"))
	const mode = "eligible-proposal-v1"
	permit := ins01Digest([]byte("shapebox/ins01-eligible-proposal-test/v1\x00" + a + b + c + d))
	if ins01PairMode(mode) != serviceinstall.INS01EligiblePair ||
		ins01ReservationApproved(mode, permit, a, b, c, d) != serviceinstall.INS01EligiblePair ||
		ins01ReservationApproved(mode, "", a, b, c, d) {
		t.Fatal("wrong proposal authority")
	}
	for _, old := range []string{"", "inspect-v1", "reserve-intent-v1", "reserve-source-v1", "compare-journal-v2",
		"spend-journal-v1", "retain-intent-v1", "stage-target-v1", "stop-admission-v1", "thawed-snapshot-v1"} {
		if ins01PairMode(old) == serviceinstall.INS01EligiblePair || ins01ReservationApproved(old, permit, a, b, c, d) {
			t.Fatal("accepted proposal authority for another action")
		}
	}
	for _, altered := range [][4]string{{d, b, c, d}, {a, d, c, d}, {a, b, d, d}, {a, b, c, a}, {a[:63], a[63:] + b, c, d}} {
		if ins01ReservationApproved(mode, permit, altered[0], altered[1], altered[2], altered[3]) {
			t.Fatal("accepted a changed proposal subject")
		}
	}
}

func TestINS01VMThawedPermission(t *testing.T) {
	a, b, c, d := ins01Digest([]byte("pair")), ins01Digest([]byte("install")), ins01Digest([]byte("generation")), ins01Digest([]byte("review"))
	const mode = "thawed-snapshot-v1"
	snapshot := ins01Digest([]byte("shapebox/ins01-thawed-snapshot-test/v1\x00" + a + b + c + d))
	if ins01ReservationApproved(mode, snapshot, a, b, c, d) != serviceinstall.INS01SnapshotEnabled ||
		ins01ReservationApproved(mode, "", a, b, c, d) {
		t.Fatal("wrong snapshot authority")
	}
	for previous, domain := range map[string]string{
		"reserve-intent-v1":  "reserve-intent-test/v1",
		"reserve-source-v1":  "reserve-source-test/v1",
		"compare-journal-v2": "compare-journal-test/v2",
		"spend-journal-v1":   "spend-journal-test/v1",
		"retain-intent-v1":   "retain-intent-test/v1",
		"stage-target-v1":    "stage-target-test/v1",
		"stop-admission-v1":  "stop-admission-test/v1",
	} {
		prior := ins01Digest([]byte("shapebox/ins01-" + domain + "\x00" + a + b + c + d))
		if ins01ReservationApproved(mode, prior, a, b, c, d) ||
			ins01ReservationApproved(previous, snapshot, a, b, c, d) {
			t.Fatal("accepted another review for the snapshot")
		}
	}
	for _, changed := range [][4]string{{d, b, c, d}, {a, d, c, d}, {a, b, d, d}, {a, b, c, a}, {a[:63], a[63:] + b, c, d}} {
		if ins01ReservationApproved(mode, snapshot, changed[0], changed[1], changed[2], changed[3]) {
			t.Fatal("accepted a changed snapshot subject")
		}
	}
}

func TestINS01VMSourcePermission(t *testing.T) {
	a, b, c, d := ins01Digest([]byte("pair")), ins01Digest([]byte("install")), ins01Digest([]byte("generation")), ins01Digest([]byte("review"))
	prior := ins01Digest([]byte("shapebox/ins01-reserve-intent-test/v1\x00" + a + b + c + d))
	source := ins01Digest([]byte("shapebox/ins01-reserve-source-test/v1\x00" + a + b + c + d))
	single := ins01Digest([]byte("shapebox/ins01-compare-journal-test/v1\x00" + a + b + c + d))
	journal := ins01Digest([]byte("shapebox/ins01-compare-journal-test/v2\x00" + a + b + c + d))
	spent := ins01Digest([]byte("shapebox/ins01-spend-journal-test/v1\x00" + a + b + c + d))
	retained := ins01Digest([]byte("shapebox/ins01-retain-intent-test/v1\x00" + a + b + c + d))
	staged := ins01Digest([]byte("shapebox/ins01-stage-target-test/v1\x00" + a + b + c + d))
	if ins01ReservationApproved("stage-target-v1", staged, a, b, c, d) != serviceinstall.INS01StageEnabled ||
		ins01ReservationApproved("retain-intent-v1", retained, a, b, c, d) != serviceinstall.INS01WriterEnabled ||
		!ins01ReservationApproved("reserve-intent-v1", prior, a, b, c, d) || !ins01ReservationApproved("reserve-source-v1", source, a, b, c, d) ||
		!ins01ReservationApproved("compare-journal-v2", journal, a, b, c, d) ||
		!ins01ReservationApproved("spend-journal-v1", spent, a, b, c, d) ||
		!ins01ReservationApproved("inspect-v1", "", a, b, c, d) || !ins01ReservationApproved("", "", a, b, c, d) {
		t.Fatal("declined a matching rehearsal")
	}
	for _, test := range []struct{ mode, permit string }{
		{"reserve-intent-v1", source}, {"reserve-source-v1", prior}, {"inspect-v1", source}, {"", source}, {"reserve-source-v1", ""}, {"other", source},
		{"compare-journal-v1", single}, {"compare-journal-v1", journal}, {"compare-journal-v2", single},
		{"reserve-intent-v1", journal}, {"reserve-source-v1", journal}, {"compare-journal-v2", source}, {"compare-journal-v2", prior}, {"inspect-v1", journal}, {"", journal}, {"compare-journal-v2", ""},
		{"stage-target-v1", ""}, {"stage-target-v1", retained}, {"stage-target-v1", spent}, {"stage-target-v1", journal}, {"stage-target-v1", prior}, {"stage-target-v1", source}, {"stage-target-v1", single},
		{"retain-intent-v1", staged}, {"spend-journal-v1", staged}, {"compare-journal-v2", staged}, {"reserve-source-v1", staged}, {"reserve-intent-v1", staged}, {"inspect-v1", staged}, {"", staged},
		{"retain-intent-v1", ""}, {"retain-intent-v1", prior}, {"retain-intent-v1", source}, {"retain-intent-v1", single}, {"retain-intent-v1", journal}, {"retain-intent-v1", spent},
		{"spend-journal-v1", retained}, {"compare-journal-v2", retained}, {"reserve-source-v1", retained}, {"reserve-intent-v1", retained}, {"inspect-v1", retained}, {"", retained},
		{"spend-journal-v1", ""}, {"spend-journal-v1", prior}, {"spend-journal-v1", source}, {"spend-journal-v1", single}, {"spend-journal-v1", journal},
		{"compare-journal-v2", spent}, {"reserve-source-v1", spent}, {"reserve-intent-v1", spent}, {"inspect-v1", spent}, {"", spent},
	} {
		if ins01ReservationApproved(test.mode, test.permit, a, b, c, d) {
			t.Fatal("accepted a different rehearsal")
		}
	}
	for _, altered := range [][4]string{{d, b, c, d}, {a, d, c, d}, {a, b, d, d}, {a, b, c, a}, {a[:63], a[63:] + b, c, d}} {
		if ins01ReservationApproved("stage-target-v1", staged, altered[0], altered[1], altered[2], altered[3]) ||
			ins01ReservationApproved("reserve-source-v1", source, altered[0], altered[1], altered[2], altered[3]) ||
			ins01ReservationApproved("compare-journal-v2", journal, altered[0], altered[1], altered[2], altered[3]) ||
			ins01ReservationApproved("retain-intent-v1", retained, altered[0], altered[1], altered[2], altered[3]) ||
			ins01ReservationApproved("spend-journal-v1", spent, altered[0], altered[1], altered[2], altered[3]) {
			t.Fatal("accepted an altered reservation pin")
		}
	}
}

func ins01Digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

type ins01VMIssuer struct {
	ctx                              context.Context
	db                               *sql.DB
	actor, session, csrf, path, data string
	enrollment                       serviceinstall.INS01VMEnrollment
	policy, target                   string
	handler                          http.Handler
	body, raw                        []byte
	prior                            machines.UpgradeIssuerHead
	review                           *machines.UpgradeAuthorizationReview
	calls                            int
	blocked                          bool
	failure                          string
}

// Match the consumed enrollment to the current certificate and effective
// inventory. An old leaf with a valid signature can outlive a rotation.
func (h *ins01VMIssuer) current(ctx context.Context, e serviceinstall.INS01VMEnrollment) bool {
	var ok bool
	err := h.db.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM machines)
 AND NOT EXISTS(SELECT FROM machine_reservations)
 AND EXISTS(SELECT FROM nodes n JOIN node_inventory i ON n.id=i.id
 JOIN node_certificates c ON c.node_id=n.id AND c.fingerprint=n.cert_fingerprint
 JOIN enrollment_tickets t ON t.node_id=n.id AND t.consumed_at IS NOT NULL AND t.certificate_pem=c.certificate_pem
 JOIN node_capacities d ON d.node_id=n.id
 JOIN node_artifact_policies p ON p.pool=n.pool
 WHERE n.id=$1 AND n.reported_generation=$2 AND n.revoked_at IS NULL AND i.state='Ready'
 AND c.status='active' AND c.fingerprint=$3 AND t.certificate_der=$4 AND sha256(t.certificate_der)=c.fingerprint
 AND n.cert_serial=c.serial AND n.cert_not_after=c.not_after AND c.not_before<=clock_timestamp()
 AND c.not_after>clock_timestamp()+interval '30 minutes'
 AND d.maintenance AND NOT d.drain_only AND p.id=$5 AND p.manifest_sha256=$6
 AND p.revoked_at IS NULL AND p.issuer_user_id=$7)`,
		e.Node, e.Generation, e.Fingerprint[:], e.LeafDER, h.policy, h.target, h.actor).Scan(&ok)
	return err == nil && ok
}

// Change just the key in the actual HTTP body. Consume a separate
// review and require refusal before evidence acquisition or SQL writes.
func (h *ins01VMIssuer) rejectChangedRequest(q machines.UpgradeAuthorizationInput, key string) bool {
	var changed machines.UpgradeAuthorizationRequest
	if json.Unmarshal(h.body, &changed) != nil {
		return false
	}
	changed.Key = "1" + changed.Key[1:]
	if ins01Digest([]byte(changed.Key)) == key {
		changed.Key = "2" + changed.Key[1:]
	}
	body, err := json.Marshal(changed)
	if err != nil || bytes.Equal(body, h.body) {
		return false
	}
	if _, ok := machines.ParseUpgradeAuthorization(q.NodeID, body); !ok {
		return false
	}
	observer, stop := context.WithTimeout(h.ctx, 10*time.Second)
	defer stop()
	opened := false
	h.review = &machines.UpgradeAuthorizationReview{Actor: h.actor, KeySHA256: key, Proposal: q, Observer: observer, VerifyGenesis: func(context.Context) (upgradegrant.GenesisLease, error) {
		opened = true
		return nil, machines.ErrConflict
	}}
	original := h.body
	h.body = body
	w := h.post(observer)
	h.body = original
	return h.calls == 1 && h.review == nil && !opened && w.Code == http.StatusConflict && !strings.Contains(w.Body.String(), "signature") && h.empty()
}

func (h *ins01VMIssuer) empty() bool {
	var ok bool
	err := h.db.QueryRowContext(h.ctx, `SELECT NOT EXISTS(SELECT FROM node_upgrade_heads)
 AND NOT EXISTS(SELECT FROM node_service_upgrades) AND NOT EXISTS(SELECT FROM node_upgrade_outcomes)
 AND NOT EXISTS(SELECT FROM audit_events WHERE action='node.upgrade.authorize')`).Scan(&ok)
	return err == nil && ok
}

func (h *ins01VMIssuer) source(ctx context.Context) (machines.UpgradeAuthorizationReview, error) {
	if h.review == nil || ctx.Err() != nil {
		return machines.UpgradeAuthorizationReview{}, machines.ErrConflict
	}
	r := *h.review
	h.review = nil
	h.calls++
	return r, nil
}

func (h *ins01VMIssuer) post(ctx context.Context) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, ins01Origin+h.path, bytes.NewReader(h.body))
	req.RemoteAddr = "127.0.0.1:31001"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", ins01Origin)
	req.Header.Set("X-CSRF-Token", h.csrf)
	req.AddCookie(&http.Cookie{Name: "__Host-shapebox", Value: h.session})
	w := httptest.NewRecorder()
	h.handler.ServeHTTP(w, req)
	return w
}

// The first call holds the audit head through cancellation. The second
// uses a fresh verifier, and the final replay has no verifier at all.
type ins01VMLease struct {
	upgradegrant.GenesisLease
	closed  int
	atClose error
}

func (l *ins01VMLease) Close() {
	l.closed++
	l.atClose = l.Context().Err()
	l.GenesisLease.Close()
}

func (h *ins01VMIssuer) submit(r machines.UpgradeAuthorizationReview, lose context.CancelFunc) ([]byte, error) {
	fail := func(step string) ([]byte, error) {
		h.failure = step
		return nil, errors.New("disposable issuer refused")
	}
	step, cancel := context.WithTimeout(h.ctx, 15*time.Second)
	defer cancel()
	if h.enrollment.CycleApproval != "" {
		// Cap the SQL probe by the inspection deadline. The audit test must
		// still join the request after deliberately canceling its observer.
		end, ok := r.Observer.Deadline()
		if !ok || !time.Now().Before(end) {
			return fail("cycle-deadline")
		}
		var finish context.CancelFunc
		step, finish = context.WithDeadline(step, end)
		defer finish()
	}
	if h.calls < 1 || h.calls > 2 || !h.current(step, h.enrollment) || h.review != nil || r.VerifyGenesis == nil || r.Actor != h.actor {
		return fail("scope")
	}
	verify := r.VerifyGenesis
	var lease *ins01VMLease
	opened := 0
	r.VerifyGenesis = func(ctx context.Context) (upgradegrant.GenesisLease, error) {
		opened++
		value, err := verify(ctx)
		if err != nil || value == nil {
			return value, err
		}
		lease = &ins01VMLease{GenesisLease: value}
		return lease, nil
	}
	h.review = &r
	if h.calls == 1 {
		tx, err := h.db.BeginTx(step, nil)
		if err != nil {
			return fail("holder")
		}
		defer tx.Rollback()
		var blocker int
		if tx.QueryRowContext(step, "SELECT pg_backend_pid() FROM audit_chain_head FOR UPDATE").Scan(&blocker) != nil {
			return fail("audit-lock")
		}
		data, err := os.Open(h.data)
		if err != nil {
			return fail("lock-path")
		}
		defer data.Close()
		done := make(chan struct{})
		var w *httptest.ResponseRecorder
		go func() {
			defer close(done)
			w = h.post(step)
		}()
		defer func() { cancel(); <-done }()
		for {
			var waiting bool
			err = h.db.QueryRowContext(step, `SELECT EXISTS(SELECT FROM pg_stat_activity
 WHERE application_name=current_setting('application_name') AND wait_event_type='Lock'
 AND $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%audit_chain_head%')`, blocker).Scan(&waiting)
			if err != nil {
				return fail("audit-query")
			}
			if waiting {
				break
			}
			select {
			case <-done:
				if opened == 0 {
					if r.Observer.Err() != nil {
						return fail("observer-lost")
					}
					if h.review != nil {
						return fail("before-source")
					}
					switch w.Code {
					case 400:
						return fail("bad-request")
					case 409:
						return fail("source-conflict")
					case 503:
						return fail("source-unavailable")
					}
					return fail("before-genesis")
				}
				if lease == nil {
					return fail("no-lease")
				}
				return fail("before-audit")
			case <-time.After(5 * time.Millisecond):
			}
		}
		if r.Observer.Err() != nil || unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB) != unix.EWOULDBLOCK {
			return fail("data-unlocked")
		}
		lose()
		select {
		case <-done:
		case <-step.Done():
			return fail("cancel-wait")
		}
		if step.Err() != nil || opened != 1 || lease == nil || lease.closed != 1 || !errors.Is(lease.atClose, context.Canceled) ||
			(w.Code != 409 && w.Code != 503) || strings.Contains(w.Body.String(), "signature") ||
			unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil || unix.Flock(int(data.Fd()), unix.LOCK_UN) != nil ||
			tx.Rollback() != nil {
			return fail("cancel-check")
		}
		h.blocked = true
		return nil, nil
	}
	w := h.post(step)
	if opened != 1 || lease == nil || lease.closed != 1 || lease.atClose != nil {
		return fail("release")
	}
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
		return fail("response")
	}
	h.prior = r.Head
	h.raw = bytes.Clone(w.Body.Bytes())
	return bytes.Clone(h.raw), nil
}

func (h *ins01VMIssuer) replay(q machines.UpgradeAuthorizationInput, key, sessionID string) bool {
	// Reconstruct the next head only from the independently pinned prior
	// and the node-verified canonical response. Never select it from SQL.
	entry, err := json.Marshal(struct {
		Sequence int             `json:"sequence"`
		Parent   string          `json:"parent_sha256"`
		Actor    string          `json:"admin_id"`
		Request  string          `json:"request_key_sha256"`
		Envelope json.RawMessage `json:"authorization"`
	}{1, h.prior.HeadSHA256, h.actor, key, json.RawMessage(h.raw)})
	if err != nil || h.review != nil || h.prior.Sequence != 0 {
		return false
	}
	head := h.prior
	head.Sequence, head.CanonicalBytes, head.HeadSHA256 = 1, len(entry), ins01Digest(entry)
	observer, stop := context.WithTimeout(h.ctx, 15*time.Second)
	defer stop()
	h.review = &machines.UpgradeAuthorizationReview{Actor: h.actor, KeySHA256: key, Proposal: q, Head: head, Observer: observer}
	w := h.post(observer)
	if h.calls != 4 || w.Code != 200 || !bytes.Equal(h.raw, w.Body.Bytes()) {
		h.failure = "response"
		return false
	}
	var ok bool
	err = h.db.QueryRowContext(observer, `SELECT (SELECT count(*) FROM node_upgrade_heads)=1
 AND EXISTS(SELECT FROM node_upgrade_heads WHERE node_id=$1 AND sequence=1
 AND install_receipt_sha256=decode($2,'hex') AND head_sha256=decode($3,'hex') AND canonical_bytes=$4)
 AND (SELECT count(*) FROM node_service_upgrades)=1
 AND EXISTS(SELECT FROM node_service_upgrades WHERE node_id=$1 AND canonical_entry=$5 AND envelope=$6)
 AND (SELECT count(*) FROM node_upgrade_outcomes)=1
 AND EXISTS(SELECT FROM node_upgrade_outcomes WHERE node_id=$1 AND install_receipt_sha256=decode($2,'hex') AND sequence=1
 AND voided_at IS NULL AND expired_at IS NULL AND reported_at IS NULL AND receipt IS NULL AND report_sha256 IS NULL AND authorization_state IS NULL)
 AND (SELECT count(*) FROM audit_events WHERE action='node.upgrade.authorize')=1
 AND EXISTS(SELECT FROM audit_events WHERE action='node.upgrade.authorize' AND outcome='succeeded'
 AND actor_id=$7 AND auth_session_id=$8 AND target_id=$1 AND details->>'authorization_sha256'=$9)`,
		q.NodeID, q.InstallSHA256, head.HeadSHA256, len(entry), entry, h.raw, h.actor, sessionID, ins01Digest(h.raw)).Scan(&ok)
	if err != nil || !ok {
		h.failure = "audit"
		return false
	}
	return true
}
