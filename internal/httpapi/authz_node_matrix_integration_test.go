//go:build integration

package httpapi

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

// authzNodeValues are the {id} and {sha} of one resource variant.
type authzNodeValues struct{ id, sha string }

// authzNodeMatrix extends the authorization matrix fixture with the
// certificates and victim records of the cross-node matrix (SEC-05). The
// fixture's node-a is the victim: every fixture record (machines, start
// operations, the suspending checkpoint, snapshot, publication, exec, exec
// job, file) is bound to it, and so are the family records seedTransitions
// and seedStates add (SEC-63). node-x is an enrolled, qualified, Ready node
// with a valid certificate and no work: the compromised node.
type authzNodeMatrix struct {
	f        *authzFixture
	victim   map[string]authzNodeValues
	ghost    map[string]authzNodeValues
	command  machines.Command // the victim's start command
	markers  []string         // victim identifiers no other caller may see
	attacker *x509.Certificate
	stranger *x509.Certificate // CA-verified, never enrolled
	retired  *x509.Certificate // the victim's rotated-out predecessor
	overlap  *x509.Certificate // the victim's predecessor after its overlap ended
	forged   *x509.Certificate // the victim's serial under another key
	seq      int
	// observation is the seeded transition's pending ownership challenge.
	observation hostruntime.TransitionOwnershipObservationRequest
	// receiptGhost is the other node's answer to each receipt row sent
	// before the victim's records of that row exist (SEC-63).
	receiptGhost map[string]authzResult
	// execCommand and fileCommand are the victim's fixture guest exec and
	// file commands (exec and file receipts).
	execCommand guestexec.Command
	fileCommand guestfile.Command
	// snapshotManifest is the fixture snapshot's manifest (restore aborts).
	snapshotManifest hostruntime.SnapshotManifest
}

// authzLeaf returns a self-signed leaf; the matrix presents it as a
// CA-verified chain, so only the database decides whose it is.
func authzLeaf(t *testing.T, serial *big.Int) *x509.Certificate {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	if serial == nil {
		serial = new(big.Int).SetBytes([]byte(authzHex(t))[:12])
	}
	template := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	return cert
}

func otherQualifiedNode(t *testing.T, f *authzFixture) *x509.Certificate {
	t.Helper()
	ctx, db := f.ctx, f.db
	manifest := map[string]string{"architecture": "amd64", "helper": strings.Repeat("1", 64), "firecracker": strings.Repeat("2", 64), "jailer": strings.Repeat("3", 64), "kernel": strings.Repeat("4", 64), "rootfs": strings.Repeat("5", 64), "data_disk": strings.Repeat("6", 64)}
	manifestRaw, _ := json.Marshal(manifest)
	qualifiedNodeAt(t, db, ctx, "node-x", strings.Repeat("b", 32), "bb", string(manifestRaw), transitiontest.QualificationGeneration(), strings.Repeat("e", 64))
	return terminalNodeCert(t, db, ctx, "node-x")
}

// The matrix's empty CSR cannot produce a rotation event. Exercise a real
// rotation after the probes so the overlap cannot change their answers.
func (x *authzNodeMatrix) checkRotationAttribution(t *testing.T, boundary int64) {
	t.Helper()
	key, csr, err := nodepki.GenerateKeyCSR()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]string{"rotation_key": authzHex(t), "csr_pem": string(csr)})
	if err != nil {
		t.Fatal(err)
	}
	req := authzRequest{method: "POST", path: "/v1/nodes/rotate", body: string(body), contentType: "application/json", clientCert: x.attacker}
	presented := sha256.Sum256(x.attacker.Raw)
	var firstSeq int64
	for _, replay := range []bool{false, true} {
		got := x.f.do(t, req)
		var reply struct {
			Node string `json:"node_id"`
			PEM  string `json:"certificate_pem"`
		}
		if got.status != 200 || json.Unmarshal([]byte(got.body), &reply) != nil || reply.Node != "node-x" {
			t.Fatalf("caller rotation replay=%t: status %d or wrong identity", replay, got.status)
		}
		pair, err := tls.X509KeyPair([]byte(reply.PEM), key)
		if err != nil {
			t.Fatal(err)
		}
		issued := sha256.Sum256(pair.Certificate[0])
		var count int
		var seq int64
		err = x.f.db.QueryRowContext(x.f.ctx, `SELECT count(*), coalesce(max(seq) FILTER (WHERE
 actor_kind='node' AND actor_id='node-x' AND target_kind='node' AND target_id='node-x'
 AND authn_method='node_mtls' AND outcome='succeeded' AND node_cert_fingerprint=$2
 AND details->>'fingerprint'=encode($3,'hex')),0)
 FROM audit_events WHERE seq>$1 AND action='certificate.rotate'`, boundary, presented[:], issued[:]).Scan(&count, &seq)
		if err != nil || count != 1 || seq == 0 || (replay && seq != firstSeq) {
			t.Fatalf("caller rotation audit replay=%t: count=%d seq=%d first=%d err=%v", replay, count, seq, firstSeq, err)
		}
		firstSeq = seq
	}
}

func newAuthzNodeMatrix(t *testing.T, f *authzFixture) *authzNodeMatrix {
	t.Helper()
	x := &authzNodeMatrix{f: f, victim: map[string]authzNodeValues{}, ghost: map[string]authzNodeValues{}}
	ctx, db := f.ctx, f.db
	row := func(q string, args []any, dest ...any) {
		t.Helper()
		if e := db.QueryRowContext(ctx, q, args...).Scan(dest...); e != nil {
			t.Fatal(q, e)
		}
	}
	var start, sha string
	row(`SELECT r.operation_id,r.command_sha256 FROM machine_command_receipts r JOIN machine_incarnations i ON i.operation_id=r.operation_id AND i.node_id=r.node_id WHERE i.machine_id=$1 AND i.node_id='node-a'`, []any{f.machine}, &start, &sha)
	var raw []byte
	row(`SELECT payload FROM outbox_events WHERE operation_id=$1 AND event_type='operation.requested' AND operation_revision=0`, []any{start}, &raw)
	if e := json.Unmarshal(raw, &x.command); e != nil || x.command.SHA256() != sha || x.command.NodeID != "node-a" {
		t.Fatal("victim start command", e)
	}
	var checkpointOp, checkpointMachine, snapshotOp, execSHA, jobSHA, fileSHA string
	row(`SELECT suspend_operation_id,machine_id FROM machine_checkpoints WHERE id=$1 AND node_id='node-a'`, []any{f.resources["checkpoint"]}, &checkpointOp, &checkpointMachine)
	row(`SELECT create_operation_id FROM disk_snapshots WHERE id=$1 AND node_id='node-a'`, []any{f.resources["snapshot"]}, &snapshotOp)
	row(`SELECT command_sha256 FROM machine_execs WHERE id=$1 AND node_id='node-a'`, []any{f.resources["exec"]}, &execSHA)
	row(`SELECT command_sha256 FROM machine_exec_jobs WHERE id=$1 AND node_id='node-a'`, []any{f.resources["exec-job"]}, &jobSHA)
	row(`SELECT command_sha256 FROM machine_files WHERE id=$1 AND node_id='node-a'`, []any{f.resources["file"]}, &fileSHA)
	hash := func() string { return authzHex(t) + authzHex(t) }
	x.victim = map[string]authzNodeValues{
		"start":         {start, sha},
		"checkpoint":    {f.resources["checkpoint"], hash()},
		"publication":   {f.resources["publication"], hash()},
		"exec":          {f.resources["exec"], execSHA},
		"exec-job":      {f.resources["exec-job"], jobSHA},
		"file":          {f.resources["file"], fileSHA},
		"qualification": {strings.Repeat("a", 32), hash()},
	}
	x.markers = []string{"node-a", f.fingerprint, f.projectA, f.machine, checkpointMachine, start, checkpointOp, snapshotOp, f.resources["snapshot"]}
	for _, k := range []string{"checkpoint", "publication", "exec", "android", "exec-job", "file"} {
		x.markers = append(x.markers, f.resources[k])
	}

	// The compromised node: enrolled, qualified, Ready, with a valid
	// certificate of its own and no work. It reports the victim's generation,
	// so a lookup that dropped its node filter would find the victim's
	// qualification consistent with the caller's own node state.
	x.attacker = otherQualifiedNode(t, f)

	// Certificates that must not authenticate: never enrolled, the victim's
	// rotated-out predecessor, its predecessor after the overlap ended, and
	// the victim's serial under another key.
	x.stranger = authzLeaf(t, nil)
	x.retired = authzLeaf(t, nil)
	x.overlap = authzLeaf(t, nil)
	x.forged = authzLeaf(t, f.nodeCert.SerialNumber)
	for _, c := range []struct {
		cert           *x509.Certificate
		status, ending string
	}{{x.retired, "retired", ""}, {x.overlap, "overlap", "clock_timestamp()-interval '1 minute'"}} {
		sum := sha256.Sum256(c.cert.Raw)
		until := "NULL"
		if c.ending != "" {
			until = c.ending
		}
		if _, e := db.ExecContext(ctx, `INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status,overlap_until) VALUES($1,'node-a',$2,$3,$4,$5,$6,`+until+`)`, sum[:], c.cert.SerialNumber.String(), c.cert.Raw, c.cert.NotBefore, c.cert.NotAfter, c.status); e != nil {
			t.Fatal("victim predecessor certificate", c.status, e)
		}
	}

	// A fixed receipt (every one but authzNodeVariantReceipts) names the
	// transition fixtures' identifiers, so its unknown-record probe is the
	// same body sent before seedTransitions and seedStates create them.
	x.observation = transitiontest.Observation(time.Now().UTC())
	x.receiptGhost = map[string]authzResult{}
	for _, r := range authzNodeRoutes {
		if r.Receipt != "" && !authzNodeVariantReceipts[r.Receipt] {
			x.receiptGhost[r.Path] = f.do(t, x.request(t, r, x.attacker, false))
		}
	}
	x.seedTransitions(t)
	x.seedStates(t)
	x.seedReboot(t)
	// Both nodes heartbeat now: AcceptQualification refuses a node whose
	// heartbeat is older than two minutes before its challenge lookup, and
	// the other node's probes run before the heartbeat row is sent.
	if _, e := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id IN('node-a','node-x')`); e != nil {
		t.Fatal(e)
	}
	for name := range authzNodeResources {
		if _, ok := x.victim[name]; !ok {
			t.Fatal("no victim value for resource", name)
		}
		x.ghost[name] = authzNodeValues{authzHex(t), hash()}
	}
	return x
}

// body renders a row for one resource variant. {key}, {seq} and the
// observation report key are fresh on every call.
func (x *authzNodeMatrix) body(t *testing.T, r authzNodeRoute, v authzNodeValues) string {
	t.Helper()
	marshal := func(value any) string {
		raw, e := json.Marshal(value)
		if e != nil {
			t.Fatal(e)
		}
		return string(raw)
	}
	command := x.command
	if v.id != x.victim["start"].id {
		command.OperationID = v.id // an unknown operation, self-consistent
	}
	observation := terminalRuntimeReport(command, "running", true)
	observation.ReportKey = authzHex(t)
	stopped := terminalRuntimeReport(command, "stopped", true)
	stop := machines.StopResult{StopOperationID: authzHex(t), CommandSHA256: command.SHA256(), Status: stopped.Status}
	x.seq++
	receipt := ""
	if r.Receipt != "" {
		receipt = x.receipt(t, r.Receipt, v)
	}
	return strings.NewReplacer("{receipt}", receipt,
		"{id}", v.id, "{sha}", v.sha, "{key}", authzHex(t), "{seq}", strconv.Itoa(1000+x.seq), "{gen}", transitiontest.QualificationGeneration(),
		"{observation}", marshal(observation), "{stop}", marshal(stop),
	).Replace(r.Body)
}

func (x *authzNodeMatrix) values(r authzNodeRoute, ghost bool) authzNodeValues {
	if r.Resource == "" {
		return authzNodeValues{}
	}
	if ghost {
		return x.ghost[r.Resource]
	}
	return x.victim[r.Resource]
}

func (x *authzNodeMatrix) request(t *testing.T, r authzNodeRoute, cert *x509.Certificate, ghost bool) authzRequest {
	t.Helper()
	if protocol, socket := authzNodeSockets[r.Path]; socket {
		return authzRequest{method: "GET", path: r.Path, socket: protocol, clientCert: cert, timeout: 5 * time.Second}
	}
	return authzRequest{method: "POST", path: r.Path, body: x.body(t, r, x.values(r, ghost)), contentType: "application/json", clientCert: cert}
}

// leak returns the first victim identifier in an answer, or "".
func (x *authzNodeMatrix) leak(got authzResult) string {
	for _, m := range x.markers {
		if m != "" && strings.Contains(got.body, m) {
			return m
		}
	}
	return ""
}

func authzRefusal(got authzResult) bool { return got.status >= 400 && got.status < 500 }

// renewMatrixCheckpoint gives both certificate-scoped lookups the same live
// work. The denial phases can outlast the one-minute discovery challenge.
// Exercise expiry deterministically, then rotate via the owner API without
// changing the admitted checkpoint, machine or reservations.
func (f *authzFixture) renewMatrixCheckpoint(t *testing.T) string {
	t.Helper()
	id := f.resources["checkpoint"]
	store := f.h.machines
	c, err := store.GetCheckpoint(f.ctx, f.owner.id, f.projectA, id)
	if err != nil || c.State != "discovering" {
		t.Fatal("expected discovering checkpoint", err)
	}
	d := c.Discovery
	d.IssuedAt = d.IssuedAt.Add(-2 * time.Minute)
	d.ExpiresAt = d.ExpiresAt.Add(-2 * time.Minute)
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.ExecContext(f.ctx, `UPDATE machine_checkpoints SET discovery=$2,discovery_expires_at=$3 WHERE id=$1`, id, string(raw), d.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	if next, err := store.NextCheckpoint(f.ctx, f.nodeCert); err != nil || next != nil {
		t.Fatal("expected empty delivery after discovery expiry", err)
	}
	next, replay, err := store.RefreshCheckpointDiscovery(f.ctx, f.owner.id, f.projectA, id, d.SHA256())
	if err != nil || replay || next.ID != id || next.Discovery.ChallengeID == d.ChallengeID {
		t.Fatal("expected fresh challenge on the same checkpoint", err)
	}
	return next.Discovery.ChallengeID
}

// TestAuthorizationMatrixCrossNode is the cross-node half of the
// authorization matrix (SEC-05, threat model B3 "Compromised node acting on
// another node's work", §5 item 7). For every node route in authzNodeRoutes:
//
//   - another node's valid certificate naming the victim's records gets
//     exactly the answer it gets for unknown identifiers (ownership before
//     state, SEC-56/57/58), a 4xx, and no victim identifier;
//   - a never-enrolled certificate, the victim's rotated-out and ended-overlap
//     predecessors, its serial under another key, its own certificate once
//     expired and once revoked all get the never-enrolled answer (revoked:
//     or the typed node_revoked of the node API);
//   - browser sessions (owner and platform admin) are refused on node routes
//     and the other node's certificate on every browser route;
//   - no refused request writes anything;
//   - the victim's own certificate reaches each lookup (Reach), so dropping a
//     node-identity check changes the other node's answer.
func TestAuthorizationMatrixCrossNode(t *testing.T) {
	f := newAuthzFixture(t)
	// The per-node request budget (burst 200) is request accounting, covered
	// by TestNodeRoutesLimitedPerNodeIdentity; this matrix sends each
	// certificate several hundred requests.
	f.h.limits = nil
	x := newAuthzNodeMatrix(t, f)
	counts := map[string]int{}
	attackerReal := map[string]authzResult{}
	stranger := func(t *testing.T, r authzNodeRoute) authzResult {
		t.Helper()
		got := f.do(t, x.request(t, r, x.stranger, false))
		if !authzRefusal(got) {
			t.Errorf("%s with a never-enrolled certificate: %s", r.Path, got)
		}
		return got
	}

	before := f.digest(t)
	if before["audit_events"] == "" {
		t.Fatal("cross-node digest omitted the audit log")
	}
	t.Run("other-node-names-victim-records", func(t *testing.T) {
		for _, r := range authzNodeRoutes {
			if r.Resource == "" {
				continue
			}
			real := f.do(t, x.request(t, r, x.attacker, false))
			ghost := f.do(t, x.request(t, r, x.attacker, true))
			if r.Receipt != "" && !authzNodeVariantReceipts[r.Receipt] {
				ghost = x.receiptGhost[r.Path]
			}
			counts["cross-node"] += 2
			attackerReal[r.Path] = real
			switch {
			case real != ghost:
				t.Errorf("%s: other node naming the victim's %s answers %s, an unknown one %s (existence oracle)", r.Path, r.Resource, real, ghost)
			case r.NotFound != "" && real.String() != r.NotFound:
				t.Errorf("%s: other node naming the victim's %s: %s, want the unknown answer %s", r.Path, r.Resource, real, r.NotFound)
			case r.NotFound == "" && !authzRefusal(real):
				t.Errorf("%s: other node naming the victim's %s is not refused 4xx: %s", r.Path, r.Resource, real)
			}
			if m := x.leak(real); m != "" {
				t.Errorf("%s: other node's answer names victim identifier %s: %s", r.Path, m, real)
			}
		}
	})
	t.Run("non-authenticating-certificates", func(t *testing.T) {
		for _, r := range authzNodeRoutes {
			if r.Reach == reachToken {
				continue // the certificate is ignored; redemption is throttled per client
			}
			base := stranger(t, r)
			for _, v := range []struct {
				name string
				cert *x509.Certificate
			}{{"retired predecessor", x.retired}, {"ended overlap", x.overlap}, {"forged serial", x.forged}} {
				got := f.do(t, x.request(t, r, v.cert, false))
				counts["identity"]++
				if got != base {
					t.Errorf("%s with the victim's %s certificate: %s, never-enrolled: %s", r.Path, v.name, got, base)
				}
			}
		}
	})
	t.Run("browser-sessions-on-node-routes", func(t *testing.T) {
		for _, r := range authzNodeRoutes {
			_, socket := authzNodeSockets[r.Path]
			for _, s := range []struct {
				name string
				cert *x509.Certificate
				sess authzSession
			}{{"platform admin session", nil, f.admin}, {"owner session", nil, f.owner}, {"admin session with the other node's certificate", x.attacker, f.admin}} {
				q := x.request(t, r, s.cert, false)
				q.session, q.origin = s.sess.token, authzOrigin
				if !socket {
					q.csrf = auth.CSRF(s.sess.token)
				}
				got := f.do(t, q)
				counts["browser-to-node"]++
				want := authzResult{403, `{"error":"machine_credentials_required"}`}
				if socket {
					want = authzResult{401, `{"error":"node_identity_required"}`}
				}
				if got != want {
					t.Errorf("%s with %s: %s, want %s", r.Path, s.name, got, want)
				}
			}
		}
	})
	t.Run("other-node-certificate-on-browser-routes", func(t *testing.T) {
		for _, route := range authzRoutes {
			if route.Class == authzPublic {
				continue
			}
			q := f.request(route, f.real(route, authzHex(t)), "")
			q.clientCert, q.origin = x.attacker, authzOrigin
			counts["node-to-browser"]++
			if got := f.do(t, q); got.status != 401 {
				t.Errorf("%s with the other node's certificate: %s", route.name(), got)
			}
		}
	})
	after := f.digest(t)
	authzSameDigest(t, "refused cross-node and identity requests", before, after)
	challenge := f.renewMatrixCheckpoint(t)
	x.markers = append(x.markers, challenge)

	// Certificate-scoped routes answer the caller's own state, which may
	// write the caller's own rows (heartbeat, challenge); check for both leaks and incorrect audit attribution.
	t.Run("other-node-certificate-scoped", func(t *testing.T) {
		// SEC-07: these routes may write legitimate caller events. A new
		// success must never identify the victim as actor, certificate or target.
		var boundary int64
		if err := f.db.QueryRowContext(f.ctx, "SELECT coalesce(max(seq),0) FROM audit_events").Scan(&boundary); err != nil {
			t.Fatal(err)
		}
		for _, r := range authzNodeRoutes {
			if r.Resource != "" || r.Reach == reachToken {
				continue
			}
			got := f.do(t, x.request(t, r, x.attacker, false))
			counts["certificate-scoped"]++
			attackerReal[r.Path] = got
			// A stale or refused certificate also omits the victim's markers.
			// Prove the other node authenticated and saw its own empty queue.
			if r.Path == "/v1/nodes/checkpoints/next" && got != (authzResult{200, `{"checkpoint":null}`}) {
				t.Errorf("expected empty checkpoint delivery for the other node, status %d", got.status)
			}
			if m := x.leak(got); m != "" {
				t.Errorf("%s: other node's answer names victim identifier %s: %s", r.Path, m, got)
			}
		}
		x.checkRotationAttribution(t, boundary)
		fingerprint := sha256.Sum256(f.nodeCert.Raw)
		var attributed bool
		if err := f.db.QueryRowContext(f.ctx, `SELECT EXISTS (
 SELECT 1 FROM audit_events WHERE seq > $1 AND outcome IN ('succeeded','accepted')
 AND (actor_id='node-a' OR node_cert_fingerprint=$2 OR target_id='node-a'))`, boundary, fingerprint[:]).Scan(&attributed); err != nil {
			t.Fatal(err)
		}
		if attributed {
			t.Error("another node caused a successful audit event naming the victim")
		}
	})

	// Reach: the victim's own certificate with the same body. Runs after the
	// digest because the victim's requests may legitimately write.
	t.Run("victim-reaches-each-lookup", func(t *testing.T) {
		for _, r := range authzNodeRoutes {
			if r.Reach == reachSocket || r.Reach == reachToken {
				continue
			}
			got := f.do(t, x.request(t, r, f.nodeCert, false))
			counts["reach"]++
			if r.Path == "/v1/nodes/checkpoints/next" {
				var reply struct{ Checkpoint machines.CheckpointOperation }
				if got.status != 200 || json.Unmarshal([]byte(got.body), &reply) != nil ||
					reply.Checkpoint.ID != f.resources["checkpoint"] || reply.Checkpoint.Discovery.ChallengeID != challenge {
					t.Error("owner did not receive the refreshed checkpoint discovery")
				}
			}
			reached := got != attackerReal[r.Path]
			if r.Resource == "" {
				reached = x.leak(got) != ""
			}
			switch {
			case r.Reach == "" && !reached:
				t.Errorf("%s: the victim's own certificate gets the other node's answer %s; the probe does not reach the node-bound lookup (seed a record or name a reach reason)", r.Path, got)
			case r.Reach != "" && r.Reach != reachOwnState && reached:
				t.Errorf("%s: reach reason %q no longer holds: victim %s, other node %s; drop the reason", r.Path, r.Reach, got, attackerReal[r.Path])
			}
			t.Logf("reach %s: victim %s | other node %s", r.Path, got, attackerReal[r.Path])
		}
	})

	sum := sha256.Sum256(f.nodeCert.Raw)
	t.Run("victim-certificate-expired", func(t *testing.T) {
		if _, e := f.db.ExecContext(f.ctx, `UPDATE node_certificates SET not_after=clock_timestamp()-interval '1 second' WHERE fingerprint=$1 AND node_id='node-a' AND status='active'`, sum[:]); e != nil {
			t.Fatal(e)
		}
		before := f.digest(t)
		for _, r := range authzNodeRoutes {
			if r.Reach == reachToken {
				continue
			}
			base := stranger(t, r)
			got := f.do(t, x.request(t, r, f.nodeCert, false))
			counts["expired"]++
			if got != base {
				t.Errorf("%s with the victim's expired certificate: %s, never-enrolled: %s", r.Path, got, base)
			}
		}
		authzSameDigest(t, "requests with an expired certificate", before, f.digest(t))
		if _, e := f.db.ExecContext(f.ctx, `UPDATE node_certificates SET not_after=clock_timestamp()+interval '1 hour' WHERE fingerprint=$1`, sum[:]); e != nil {
			t.Fatal(e)
		}
	})
	t.Run("victim-revoked", func(t *testing.T) {
		// The fixture node holds checkpoint storage; accept leaving it
		// charged (CKP-104 revoke gate).
		revoke := authzRoute{Method: "POST", Path: "/v1/nodes/{node}/revoke", Class: authzAdmin, Body: `{"accept_checkpoint_hold_leak":true}`}
		if got := f.do(t, f.request(revoke, f.real(revoke, ""), f.admin.token)); got.status/100 != 2 {
			t.Fatal("revoke victim", got)
		}
		typed := authzResult{403, `{"error":"node_revoked","node_id":"node-a"}`}
		before := f.digest(t)
		typedRoutes := 0
		for _, r := range authzNodeRoutes {
			if r.Reach == reachToken {
				continue
			}
			base := stranger(t, r)
			got := f.do(t, x.request(t, r, f.nodeCert, false))
			counts["revoked"]++
			if got == typed && got != base {
				typedRoutes++
				continue
			}
			if got != base {
				t.Errorf("%s with the victim's revoked certificate: %s, never-enrolled: %s", r.Path, got, base)
			}
		}
		authzSameDigest(t, "requests with a revoked certificate", before, f.digest(t))
		t.Logf("revoked: %d routes answer the typed node_revoked", typedRoutes)
	})
	t.Logf("cross-node matrix: %d node routes, cases by phase %v", len(authzNodeRoutes), counts)
}

func authzSameDigest(t *testing.T, what string, before, after map[string]string) {
	t.Helper()
	var changed []string
	for name, sum := range before {
		if after[name] != sum {
			changed = append(changed, name)
		}
	}
	for name := range after {
		if _, ok := before[name]; !ok {
			changed = append(changed, name)
		}
	}
	sort.Strings(changed)
	if len(changed) != 0 {
		t.Errorf("%s changed persistent state in tables %v", what, changed)
	}
}
