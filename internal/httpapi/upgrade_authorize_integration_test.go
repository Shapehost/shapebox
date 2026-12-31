//go:build integration

package httpapi

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/release"
	"github.com/shapehost/shapebox/internal/terminalrelay"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/migrations"
)

// The independent installation and observation are synthetic. Session,
// release verification, maintenance, grant signing and audit use real paths.
type httpGenesisLease struct {
	ctx    context.Context
	proof  upgradegrant.GenesisEvidence
	closed bool
}

func (l *httpGenesisLease) Context() context.Context { return l.ctx }
func (l *httpGenesisLease) Close()                   { l.closed = true }
func (l *httpGenesisLease) Evidence() (upgradegrant.GenesisEvidence, bool) {
	return l.proof, !l.closed && l.ctx.Err() == nil
}

func TestUpgradeAuthorizationHTTP(t *testing.T) {
	testUpgradeAuthorizationHTTP(t, nil)
}

func testUpgradeAuthorizationHTTP(t *testing.T, replay func(*Handler, *machines.UpgradeAuthorizationReview, hostruntime.RuntimeArtifacts, string, string)) {
	f := newPolicyFixture(t, nil)
	db, ctx := f.svc.Database(), t.Context()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	sum := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	key, err := executiongrant.GenerateKey()
	check(err)
	signer, err := executiongrant.NewSigner(key)
	check(err)
	store := machines.NewStoreWithSigner(db, signer)
	cfg := config.Config{
		Listen: "127.0.0.1:443", ExternalOrigin: policyOrigin, DatabaseURLFile: "/unused", TLSCertFile: "/cert", TLSKeyFile: "/key",
		AuthenticationPolicy: &config.AuthenticationPolicyConfig{MaxAuthAgeSeconds: 600},
	}
	p, err := f.svc.Authenticate(ctx, f.admin.SessionToken)
	check(err)
	actor := p.User.ID
	session := &http.Cookie{Name: f.h.cookie, Value: f.admin.SessionToken}
	other := f.sessionFrom(f.passwordLogin("admin@example.test"))
	user := f.sessionFrom(f.passwordLogin("user@example.test"))
	if other == nil || user == nil || other.Value == session.Value {
		t.Fatal("expected independent logins")
	}
	const node = hex32a
	const path = "/v1/nodes/" + node + "/upgrade-authorize"
	const requestKey = "upgrade-http"
	head := machines.UpgradeIssuerHead{InstallSHA256: sum("install"), KeyID: signer.KeyID(), PublicKey: signer.PublicKey()}
	head.HeadSHA256 = sum("linux_node_service_upgrade_issuer/v1\x00" + node + head.InstallSHA256)
	review := machines.UpgradeAuthorizationReview{Actor: actor, KeySHA256: sum(requestKey), Head: head}
	signUpgradeHTTPRelease(t, &review)
	old := hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: hex64a, Firecracker: hex64a, Jailer: hex64a, Kernel: hex64a, RootFS: hex64a, DataDisk: hex64a}
	review.Source = hostruntime.HostGeneration{
		Version: 1, BootID: "01234567-89ab-cdef-0123-456789abcdef", MachineIDHash: hex64a,
		Architecture: "amd64", Kernel: "test-kernel", CPUIdentitySHA256: hex64a, HelperSHA256: old.Helper, ProfileSHA256: hex64a,
		WorkspaceDevice: 1, WorkspaceInode: 2, FilesystemType: 3, CgroupDevice: 4, CgroupInode: 5, Artifacts: &old, PreflightPolicySHA256: hex64a,
	}
	policies := enrollment.NewStore(db, nil)
	_, err = policies.ApproveArtifacts(ctx, actor, "lab", strings.Repeat("b", 32), old)
	check(err)
	generation := review.Source.SHA256()
	qualifiedNodeAt(t, db, ctx, node, strings.Repeat("c", 32), "aa", authzJSON(old), generation, hex64a)
	check(store.ConfigureCapacity(ctx, actor, node, machines.Capacity{VCPUs: 4, MemoryMiB: 1536, DiskMiB: 1536}))
	target := old
	target.Helper = sum("new helper")
	policy, err := policies.ApproveArtifacts(ctx, actor, "lab", strings.Repeat("d", 32), target)
	check(err)
	review.Proposal = machines.UpgradeAuthorizationInput{
		NodeID: node, InstallSHA256: head.InstallSHA256, GenerationSHA256: generation,
		ManifestSHA256: review.Pins.ManifestSHA256, PolicyID: policy.ID, ValiditySeconds: 600,
	}
	body := authzJSON(machines.UpgradeAuthorizationRequest{Key: requestKey, Class: "ii", UpgradeAuthorizationInput: review.Proposal})
	var last *httpGenesisLease
	review.VerifyGenesis = func(step context.Context) (upgradegrant.GenesisLease, error) {
		now := time.Now().UTC().Add(-time.Second)
		last = &httpGenesisLease{ctx: step, proof: upgradegrant.GenesisEvidence{
			NodeID: node, GenerationSHA256: generation, InstallReceiptSHA256: head.InstallSHA256,
			ExecutionPublicKey: head.PublicKey, KeyID: head.KeyID, HeadSHA256: head.HeadSHA256,
			ObservedAt: now, CheckedAt: now, CertificateExpires: now.Add(time.Hour),
		}}
		return last, nil
	}
	observer, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	review.Observer = observer
	reads := 0
	source := func(context.Context) (machines.UpgradeAuthorizationReview, error) {
		reads++
		return review, nil
	}
	reject := func(cfg config.Config, s *machines.Store, read machines.UpgradeAuthorizationSource) {
		t.Helper()
		if h, err := NewWithUpgradeAuthorization(f.svc, cfg, s, actor, read); err == nil || h != nil {
			t.Fatal("enabled unsafe issuer")
		}
	}
	reject(cfg, store, nil)
	reject(cfg, machines.NewStore(db), source)
	reject(cfg, machines.NewStoreWithSigner(new(sql.DB), signer), source)
	reject(config.Config{DevLoopback: true, Listen: "127.0.0.1:9000", ExternalOrigin: "http://127.0.0.1:9000", DatabaseURLFile: "/unused"}, store, source)
	post := func(session *http.Cookie, payload string, want int) string {
		t.Helper()
		w := f.do("POST", path, payload, session)
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
			t.Fatal("unexpected response", w.Code, want)
		}
		if want != 200 && (strings.Contains(w.Body.String(), head.InstallSHA256) || strings.Contains(w.Body.String(), requestKey) || strings.Contains(w.Body.String(), "signature")) {
			t.Fatal("private response on refusal")
		}
		return w.Body.String()
	}
	h, err := NewWithMachines(f.svc, cfg, nil, store)
	check(err)
	f.h = h.(*Handler)
	post(session, body, 404)
	h, err = NewWithUpgradeAuthorization(f.svc, cfg, store, actor, source)
	check(err)
	if EnableUpgradeAuthorization(h, actor, source) == nil {
		t.Fatal("constructor did not reserve the issuer")
	}
	for _, invalid := range []http.Handler{nil, (*Handler)(nil), http.NotFoundHandler(), &Handler{secure: true, service: f.svc}} {
		if EnableUpgradeAuthorization(invalid, actor, source) == nil {
			t.Fatal("accepted invalid handler")
		}
	}

	// Assemble the dashboard before registering the issuer, just as a
	// terminal-enabled control plane assembles its final handler.
	relay, stopRelay := context.WithCancel(ctx)
	broker := terminalrelay.New(relay)
	defer broker.Close()
	defer stopRelay()
	h, err = NewWithTerminalRelay(f.svc, cfg, policies, store, broker, relay)
	check(err)
	f.h = h.(*Handler)
	_, err = EnableUpgradeHeartbeatReviews(h)
	check(err)
	registry := f.h.upgradeHeartbeats
	if EnableUpgradeAuthorization(h, actor, nil) == nil || f.h.upgradeAuthorizer != nil {
		t.Fatal("invalid source claimed the issuer")
	}
	results := make(chan error, 8)
	for range cap(results) {
		go func() { results <- EnableUpgradeAuthorization(h, actor, source) }()
	}
	winners := 0
	for range cap(results) {
		if <-results == nil {
			winners++
		}
	}
	issuer := f.h.upgradeAuthorizer
	if winners != 1 || issuer == nil || registry == nil || f.h.upgradeHeartbeats != registry ||
		f.h.enrollment != policies || f.h.terminalBroker != broker || f.h.terminalContext != relay || f.h.machines != store {
		t.Fatal("issuer registration replaced dashboard state or admitted multiple writers")
	}
	if EnableUpgradeAuthorization(h, f.user, source) == nil || f.h.upgradeAuthorizer != issuer || reads != 0 {
		t.Fatal("registration replaced or invoked the source")
	}
	post(nil, body, 401)
	post(user, body, 403)
	post(session, strings.Replace(body, node, strings.Repeat("f", 32), 1), 400)
	post(session, strings.Replace(body, `{`, `{"head":{},`, 1), 400)
	post(session, strings.Replace(body, `{`, `{"class":"ii",`, 1), 400)
	post(session, strings.Replace(body, `"ii"`, `"iii"`, 1), 400)
	post(session, body+"\n", 400)
	if reads != 0 {
		t.Fatal("unauthorized or malformed request reached independent evidence")
	}
	if authzJSON(review) != "{}" {
		t.Fatal("review must not serialize")
	}
	review.Actor = f.user
	post(session, body, 409)
	review.Actor = actor
	review.Observer = context.Background()
	post(session, body, 409)
	review.Observer = observer
	post(session, strings.Replace(body, requestKey, "changed", 1), 409)
	if last != nil {
		t.Fatal("mismatched or unbounded review reached genesis")
	}
	// An active node must be refused. Two sessions share the audit window.
	post(session, body, 409)
	post(other, body, 409)
	var ok bool
	check(db.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM node_upgrade_heads)
 AND NOT EXISTS(SELECT FROM node_service_upgrades) AND NOT EXISTS(SELECT FROM node_upgrade_outcomes)
 AND (SELECT count(*) FROM audit_events WHERE action='node.upgrade.authorize')=1
 AND EXISTS(SELECT FROM audit_events WHERE action='node.upgrade.authorize' AND outcome='refused'
 AND actor_id=$1 AND auth_session_id=$2 AND target_id=$3 AND reason_code='conflict')`, actor, p.SessionID, node).Scan(&ok))
	if !ok || last == nil || !last.closed {
		t.Fatal("expected one attributed refusal, no retained grant and a closed lease")
	}
	if w := f.do("POST", "/v1/nodes/"+node+"/maintenance-mode", `{"from":"active","to":"cordoned"}`, session); w.Code != 200 {
		t.Fatal("maintenance transition", w.Code)
	}
	last = nil
	raw := post(session, body, 200)
	var signed upgradegrant.Envelope
	check(json.Unmarshal([]byte(raw), &signed))
	pub, err := base64.RawURLEncoding.DecodeString(head.PublicKey)
	check(err)
	sig, err := base64.RawURLEncoding.DecodeString(signed.Signature)
	check(err)
	if last == nil || !last.closed || authzJSON(signed) != raw || signed.Payload.NodeID != node ||
		signed.Payload.Artifacts != target || signed.Payload.PolicyID != policy.ID || signed.Payload.Class != "ii" ||
		!ed25519.Verify(pub, []byte(upgradegrant.Domain+authzJSON(signed.Payload)), sig) {
		t.Fatal("expected a signed, canonical grant after lease release")
	}
	// Reconstruct the independent successor from the known predecessor and
	// the verified response. Replay without the signed release or genesis.
	entry := authzJSON(struct {
		Sequence         int             `json:"sequence"`
		Parent           string          `json:"parent_sha256"`
		AdminID          string          `json:"admin_id"`
		RequestKeySHA256 string          `json:"request_key_sha256"`
		Authorization    json.RawMessage `json:"authorization"`
	}{1, head.HeadSHA256, actor, review.KeySHA256, json.RawMessage(raw)})
	review.Head.Sequence, review.Head.CanonicalBytes, review.Head.HeadSHA256 = 1, len(entry), sum(entry)
	review.Archive, review.VerifyGenesis = "", nil
	if post(other, body, 200) != raw {
		t.Fatal("retry changed committed bytes")
	}
	check(db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM node_service_upgrades)=1
 AND EXISTS(SELECT FROM node_service_upgrades WHERE node_id=$1 AND envelope=$2)
 AND (SELECT count(*) FROM node_upgrade_outcomes)=1
 AND (SELECT count(*) FROM audit_events WHERE action='node.upgrade.authorize')=2
 AND EXISTS(SELECT FROM audit_events WHERE action='node.upgrade.authorize' AND outcome='succeeded'
 AND actor_id=$3 AND auth_session_id=$4 AND target_id=$1 AND details->>'authorization_sha256'=$5)`,
		node, []byte(raw), actor, p.SessionID, sum(raw)).Scan(&ok))
	if !ok {
		t.Fatal("audit or stored grant did not match the response")
	}
	before := reads
	_, err = db.ExecContext(ctx, `UPDATE auth_sessions SET created_at=created_at-interval '11 minutes' WHERE id=$1`, p.SessionID)
	check(err)
	post(session, body, 401)
	if reads != before {
		t.Fatal("stale login reached review")
	}
	cancel()
	post(other, body, 409)
	if replay != nil {
		before := reads
		replay(f.h, &review, target, requestKey, raw)
		check(db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM node_service_upgrades)=1
 AND (SELECT count(*) FROM node_upgrade_outcomes)=1
 AND (SELECT count(*) FROM audit_events WHERE action='node.upgrade.authorize' AND outcome='succeeded')=1`).Scan(&ok))
		if !ok || reads != before+1 {
			t.Fatal("expected a single reviewed retry and no new authorization")
		}
	}
}

// A tiny real signed Linux release. The publisher and execution key are
// independent and exist only for the lifetime of the test.
func signUpgradeHTTPRelease(t *testing.T, review *machines.UpgradeAuthorizationReview) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	publisher, key, err := ed25519.GenerateKey(nil)
	check(err)
	execution, err := base64.RawURLEncoding.DecodeString(review.Head.PublicKey)
	check(err)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	check(err)
	digest := func(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }
	m := release.Manifest{
		Format: release.Format, Product: release.Product, Version: "v2.1.0", SourceCommit: strings.Repeat("a", 40),
		GoVersion: "go1.27.3", OS: "linux", Arch: "amd64", KeyID: release.KeyID(publisher),
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(path string, data []byte, mode uint32) {
		t.Helper()
		entry := release.Entry{Path: path, Size: int64(len(data)), SHA256: digest(data), Mode: mode}
		m.Files = append(m.Files, entry)
		check(tw.WriteHeader(&tar.Header{Name: path, Size: entry.Size, Mode: int64(mode), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}))
		_, err := tw.Write(data)
		check(err)
	}
	for _, name := range []string{release.LicensePath, release.NoticePath, release.ThirdPartyNoticesPath} {
		add(name, []byte("fixture"), 0644)
	}
	const binary, contents = "node-agent", "new helper"
	add("bin/"+binary, []byte(contents), 0755)
	sbom := fmt.Sprintf(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[{"name":"bin/%s","SPDXID":"SPDXRef-agent","versionInfo":%q,"checksums":[{"algorithm":"SHA256","checksumValue":%q}]}],"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-agent"}]}`, binary, m.Version, digest([]byte(contents)))
	add("sbom/"+binary+".spdx.json", []byte(sbom), 0644)
	epoch := 2
	compat, err := release.CanonicalCompat(release.Compat{
		Version: 2, Release: m.Version, SourceCommit: m.SourceCommit, CPMinSchemaVersion: 99,
		NodeRollbackFloor: "v2.0.0", SecurityEpoch: &epoch, PreflightDigestVersion: 2,
		SnapshotFormat: "v1", TransitionFrom: []string{},
	})
	check(err)
	add(release.CompatPath, compat, 0644)
	check(tw.Close())
	check(gz.Close())
	m.Archive = release.Archive{Name: "release.tar.gz", Size: int64(buf.Len()), SHA256: digest(buf.Bytes())}
	raw, sig, err := release.Sign(m, key)
	check(err)
	write := func(name string, b []byte) string {
		path := filepath.Join(dir, name)
		check(os.WriteFile(path, b, 0600))
		return path
	}
	review.Manifest, review.Signature, review.Archive = write("manifest.json", raw), write("manifest.sig", sig), write(m.Archive.Name, buf.Bytes())
	review.Pins = machines.UpgradeAuthorizationPins{
		Version: m.Version, ManifestSHA256: digest(raw), Publisher: publisher, OtherKeys: []ed25519.PublicKey{execution},
		SecurityFloor: &epoch, CPRelease: m.Version, PreviousRelease: "v2.0.0", CPSchemaVersion: int(migrations.Version),
	}
}
