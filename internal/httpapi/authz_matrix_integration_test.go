//go:build integration

package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/desktoprelay"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/filestreamrelay"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/guestpty"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/previeworigin"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/terminalrelay"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

const (
	authzOrigin      = "https://console.control.test"
	authzPreviewBase = "https://apps.preview.test"
	authzCookie      = "__Host-shapebox"
	authzPassword    = "long matrix password"
)

type authzSession struct {
	id, token string
}

type authzFixture struct {
	db          *sql.DB
	ctx         context.Context
	svc         *auth.Service
	h           *Handler
	admin       authzSession // platform admin; owns only home and bare
	owner       authzSession // owner of project A
	viewer      authzSession // viewer of project A
	foreign     authzSession // owner of project B; no membership in A
	home        string       // admin-owned project with machine and publication quota
	bare        string       // admin-owned project without quota rows
	projectA    string
	projectB    string
	machine     string // running machine in project A
	template    string
	policy      string // node artifact policy
	operation   string // project A operation
	resources   map[string]string
	nodeCert    *x509.Certificate
	fingerprint string
	signer      *executiongrant.Signer // the store's execution-grant signer
	cases       int
}

func authzHex(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		t.Fatal(e)
	}
	return hex.EncodeToString(b[:])
}

// authzDatabase builds the matrix fixture's database: httpDatabase, or the
// SEC-07 role split's runtime role (TestAuthorizationMatrixUnderRoleSplit).
var authzDatabase = httpDatabase

func newAuthzFixture(t *testing.T) *authzFixture {
	t.Helper()
	db, setup := authzDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	_ = setup
	svc := auth.NewService(db)
	bootstrap, e := auth.GenerateToken()
	if e != nil {
		t.Fatal(e)
	}
	if e = svc.IssueBootstrap(ctx, bootstrap, time.Minute); e != nil {
		t.Fatal(e)
	}
	adminLogin, e := svc.RedeemBootstrap(ctx, bootstrap, "matrix-admin@example.test", authzPassword, "Admin Home")
	if e != nil {
		t.Fatal(e)
	}
	f := &authzFixture{db: db, ctx: ctx, svc: svc, admin: authzSession{adminLogin.User.ID, adminLogin.SessionToken}, resources: map[string]string{}}
	homes, e := svc.Projects(ctx, adminLogin.SessionToken)
	if e != nil || len(homes) != 1 {
		t.Fatal("home project", e)
	}
	f.home = homes[0].ID
	provision := func(key, action string, spec auth.ProvisionSpec, password string) auth.ProvisionReceipt {
		t.Helper()
		r, e := svc.Provision(ctx, adminLogin.SessionToken, key, action, spec, password)
		if e != nil {
			t.Fatal(action, e)
		}
		return r
	}
	login := func(email string) authzSession {
		t.Helper()
		r, e := svc.Login(ctx, email, authzPassword)
		if e != nil {
			t.Fatal(email, e)
		}
		return authzSession{r.User.ID, r.SessionToken}
	}
	ownerID := provision(authzHex(t), "user.create", auth.ProvisionSpec{Email: "matrix-owner@example.test"}, authzPassword).UserID
	viewerID := provision(authzHex(t), "user.create", auth.ProvisionSpec{Email: "matrix-viewer@example.test"}, authzPassword).UserID
	foreignID := provision(authzHex(t), "user.create", auth.ProvisionSpec{Email: "matrix-foreign@example.test"}, authzPassword).UserID
	f.projectA = provision(authzHex(t), "project.create", auth.ProvisionSpec{Name: "Project A", OwnerID: ownerID}, "").ProjectID
	f.projectB = provision(authzHex(t), "project.create", auth.ProvisionSpec{Name: "Project B", OwnerID: foreignID}, "").ProjectID
	f.bare = provision(authzHex(t), "project.create", auth.ProvisionSpec{Name: "Admin Bare", OwnerID: f.admin.id}, "").ProjectID
	provision(authzHex(t), "member.set", auth.ProvisionSpec{ProjectID: f.projectA, UserID: viewerID, Role: "viewer"}, "")
	f.owner, f.viewer, f.foreign = login("matrix-owner@example.test"), login("matrix-viewer@example.test"), login("matrix-foreign@example.test")
	var memberships int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM project_memberships WHERE project_id=$1 AND user_id=$2`, f.projectA, f.admin.id).Scan(&memberships); e != nil || memberships != 0 {
		t.Fatal("platform admin must not be a member of project A", memberships, e)
	}
	// Both admin projects must carry owner membership, or their probes would
	// be refused by the membership check alone and prove nothing.
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM project_memberships WHERE project_id IN ($1,$2) AND user_id=$3 AND role='owner'`, f.home, f.bare, f.admin.id).Scan(&memberships); e != nil || memberships != 2 || f.home == f.bare {
		t.Fatal("platform admin must own its home and bare projects", memberships, e)
	}

	// A qualified node, artifact policy, template and a running machine in A.
	manifest := map[string]string{"architecture": "amd64", "helper": strings.Repeat("1", 64), "firecracker": strings.Repeat("2", 64), "jailer": strings.Repeat("3", 64), "kernel": strings.Repeat("4", 64), "rootfs": strings.Repeat("5", 64), "data_disk": strings.Repeat("6", 64)}
	raw, _ := json.Marshal(manifest)
	f.policy = strings.Repeat("c", 32)
	if _, e = db.ExecContext(ctx, `INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES($1,$2,$1,'lab',$3,repeat('e',64))`, f.policy, f.admin.id, string(raw)); e != nil {
		t.Fatal(e)
	}
	// The node reports the generation of its accepted qualification's lane,
	// whose receipt digest is that of a valid provenance record, so the
	// cross-node matrix's provenance row reaches an exact acceptance (SEC-63).
	provenance := transitiontest.QualificationProvenance(strings.Repeat("a", 32))
	qualifiedNodeAt(t, db, ctx, "node-a", strings.Repeat("a", 32), "aa", string(raw), transitiontest.QualificationGeneration(), provenance.ReceiptSHA256)
	f.nodeCert = terminalNodeCert(t, db, ctx, "node-a")
	sum := sha256.Sum256(f.nodeCert.Raw)
	f.fingerprint = hex.EncodeToString(sum[:])
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	f.signer = signer
	store := machines.NewStoreWithSigner(db, signer)
	if e = store.ConfigureCapacity(ctx, f.admin.id, "node-a", machines.Capacity{VCPUs: 8, MemoryMiB: 4096, DiskMiB: 8192}); e != nil {
		t.Fatal(e)
	}
	if e = store.ConfigureQuota(ctx, f.admin.id, f.projectA, machines.Quota{Pool: "lab", Machines: 4, VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000}); e != nil {
		t.Fatal(e)
	}
	template, _, e := store.RegisterTemplate(ctx, f.admin.id, "matrix-template", machines.TemplateSpec{Name: "matrix", Pool: "lab", ArtifactPolicyID: f.policy, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512})
	if e != nil {
		t.Fatal(e)
	}
	f.template = template.ID
	m, _, e := store.Create(ctx, f.owner.id, f.projectA, "matrix-machine", template.ID)
	if e != nil {
		t.Fatal(e)
	}
	f.machine = m.ID
	command, e := store.NextCommand(ctx, f.nodeCert)
	if e != nil || command == nil {
		t.Fatal("start command", e)
	}
	if _, e = store.AckCommand(ctx, f.nodeCert, command.OperationID, command.SHA256()); e != nil {
		t.Fatal(e)
	}
	if _, _, e = store.ObserveRuntime(ctx, f.nodeCert, terminalRuntimeReport(*command, "running", true)); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRowContext(ctx, `SELECT id FROM operations WHERE project_id=$1 ORDER BY created_at LIMIT 1`, f.projectA).Scan(&f.operation); e != nil {
		t.Fatal(e)
	}

	// Production-shaped handler: TLS, enrollment, machines and every relay.
	ca, caKey, e := nodepki.GenerateCA()
	if e != nil {
		t.Fatal(e)
	}
	issuer, e := nodepki.LoadIssuer(ca, caKey)
	if e != nil {
		t.Fatal(e)
	}
	relayCtx, stopRelays := context.WithCancel(context.Background())
	terminalBroker := terminalrelay.New(relayCtx)
	previewBroker := previewrelay.New(relayCtx)
	fileBroker := filestreamrelay.New(relayCtx)
	desktopBroker := desktoprelay.New(relayCtx)
	t.Cleanup(func() { stopRelays(); terminalBroker.Close() })
	cfg := config.Config{Listen: "127.0.0.1:443", ExternalOrigin: authzOrigin, DatabaseURLFile: "/test/database-url", TLSCertFile: "/test/tls.crt", TLSKeyFile: "/test/tls.key", ExecutionSigningKeyFile: "/test/execution-signing.key", NodeCACertFile: "/test/node-ca.crt", NodeCAKeyFile: "/test/node-ca.key", PublicationBackendID: "matrix", PublicationBackendSHA256: strings.Repeat("b", 64), PublicationBackendScope: "local"}
	nodes := enrollment.NewStore(db, issuer)
	handler, e := NewWithTerminalRelay(svc, cfg, nodes, store, terminalBroker, relayCtx)
	if e != nil {
		t.Fatal(e)
	}
	// An unredeemed enrollment ticket for the administrator cancellation route.
	ticket, e := nodes.Issue(ctx, f.admin.id, "lab", "authz-matrix-ticket", 10*time.Minute)
	if e != nil {
		t.Fatal("ticket", e)
	}
	f.resources["ticket"] = ticket.ID
	// An outstanding certificate recovery ticket of the fixture node for the
	// administrator cancellation route (INS-08). The row is a fixture: the
	// node's certificate is not expired, so the store would not issue one.
	f.resources["recovery"] = strings.Repeat("7", 32)
	if _, e = db.ExecContext(ctx, `INSERT INTO node_certificate_recoveries(id,node_id,issuer_user_id,request_key,prior_fingerprint,csr_sha256,token_hash,ttl_seconds,expires_at) VALUES($1,'node-a',$2,'authz-matrix-recovery',decode($3,'hex'),decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),300,clock_timestamp()+interval '5 minutes')`, f.resources["recovery"], f.admin.id, f.fingerprint); e != nil {
		t.Fatal("recovery", e)
	}
	policy, e := previeworigin.New(authzOrigin, authzPreviewBase)
	if e != nil {
		t.Fatal(e)
	}
	if e = EnablePreviewRelay(handler, previewBroker, relayCtx, &policy); e != nil {
		t.Fatal(e)
	}
	if e = EnableFileStreamRelay(handler, fileBroker, relayCtx); e != nil {
		t.Fatal(e)
	}
	if e = EnableDesktopRelay(handler, desktopBroker, relayCtx); e != nil {
		t.Fatal(e)
	}
	f.h = handler.(*Handler)

	// Owner-created sub-resources so existence probes use real identifiers.
	p, e := svc.Authenticate(ctx, f.owner.token)
	if e != nil {
		t.Fatal(e)
	}
	lease, e := store.AcquireKeepalive(ctx, p, f.projectA, f.machine, "fixture", 60)
	if e != nil {
		t.Fatal("lease", e)
	}
	f.resources["lease"] = lease.ID
	exec, _, e := store.AdmitExec(ctx, f.owner.id, f.projectA, f.machine, "fixture", machines.ExecInput{Argv: []string{"/bin/true"}, Env: []string{}, Cwd: "/", TimeoutMS: 1000, MaxOutputBytes: 1024})
	if e != nil {
		t.Fatal("exec", e)
	}
	f.resources["exec"] = exec.ID
	// One bounded guest operation may be pending per machine. Age the exec out
	// of the pending window (keeping its private retention) so a file can be
	// admitted; both records stay readable for existence probes.
	if _, e = db.ExecContext(ctx, `UPDATE machine_execs SET issued_at=issued_at-interval '6 minutes',expires_at=expires_at-interval '6 minutes',private_until=private_until-interval '6 minutes' WHERE id=$1`, exec.ID); e != nil {
		t.Fatal(e)
	}
	job, _, e := store.AdmitExecJob(ctx, f.owner.id, f.projectA, f.machine, "fixture", machines.ExecJobInput{Argv: []string{"/bin/true"}, Env: []string{}, Cwd: "/", MaxRuntimeMS: 1000, TailBytes: 16})
	if e != nil {
		t.Fatal("exec job", e)
	}
	f.resources["exec-job"] = job.ID
	file, _, e := store.AdmitFile(ctx, f.owner.id, f.projectA, f.machine, "fixture", machines.FileInput{Action: "get", Name: "matrix.txt", TimeoutMS: 1000})
	if e != nil {
		t.Fatal("file", e)
	}
	f.resources["file"] = file.ID
	terminal, _, e := store.CreateTerminal(ctx, p, f.projectA, f.machine, "fixture", guestpty.OpenSpec{Rows: 24, Cols: 80, IdleTimeoutMS: 60000, MaxLifetimeMS: 3600000})
	if e != nil {
		t.Fatal("terminal", e)
	}
	f.resources["terminal"] = terminal.ID
	desktop, _, e := store.CreateDesktop(ctx, p, f.projectA, f.machine, "fixture", "control")
	if e != nil {
		t.Fatal("desktop", e)
	}
	f.resources["desktop"] = desktop.ID
	host, e := policy.RouteHost(f.projectA, f.machine, "fixture")
	if e != nil {
		t.Fatal(e)
	}
	preview, _, e := store.CreatePreview(ctx, p, f.projectA, f.machine, "fixture", 8080, host)
	if e != nil {
		t.Fatal("preview", e)
	}
	f.resources["preview"] = preview.ID
	transfer, _, e := store.CreateFileTransfer(ctx, p, f.projectA, f.machine, "fixture", machines.FileTransferInput{Action: "get", Name: "matrix.bin", MaxBytes: 1024})
	if e != nil {
		t.Fatal("transfer", e)
	}
	f.resources["transfer"] = transfer.ID
	f.seedRecords(t, store, p)
	return f
}

// Match the completed capture and its still-held charge for both the
// publication source and the separate snapshot awaiting deletion.
func (f *authzFixture) seedSnapshotBacking(t *testing.T, m hostruntime.SnapshotManifest) {
	t.Helper()
	c := m.Command
	result := hostruntime.SnapshotResult{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), SnapshotID: c.SnapshotID, State: "ready", Manifest: &m, ManifestSHA256: m.SHA256()}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(raw)
	completion := machines.SnapshotCompletion{OperationID: c.OperationID, SnapshotID: c.SnapshotID, CommandSHA256: c.SHA256(), ManifestSHA256: m.SHA256(), State: "ready", DiskReservationHeld: true, CompletedAt: m.CreatedAt}
	_, err = f.db.ExecContext(f.ctx, `INSERT INTO snapshot_operations(operation_id,snapshot_id,node_id,action,command,command_sha256,requested_at,completed_at,result,result_sha256,completion)
 SELECT create_operation_id,id,node_id,'create',command,$2,$3,ready_at,$4,$5,$6 FROM disk_snapshots WHERE id=$1`, c.SnapshotID, c.SHA256(), c.IssuedAt, string(raw), hash[:], completion)
	if err != nil {
		t.Fatal(err)
	}
	mib := (m.Root.Bytes + m.Data.Bytes + (1 << 20) - 1) >> 20
	_, err = f.db.ExecContext(f.ctx, `INSERT INTO snapshot_reservations(snapshot_id,project_id,node_id,disk_mib) VALUES($1,$2,$3,$4)`, c.SnapshotID, c.ProjectID, c.SourceNodeID, mib)
	if err != nil {
		t.Fatal(err)
	}
}

// seedRecords gives the checkpoint, snapshot, publication and Android routes
// real project-A rows (finding SEC-09). With placeholder ids a cross-project
// probe is refused by the missing row alone, so deleting a membership check
// in the store read would go unnoticed. The checkpoint comes from the real
// Suspend admission on a second running machine, so its record is
// product-shaped and f.machine stays free for guest operations. The snapshot and
// publication are presentation rows shaped like seedRecoveryBrowser's; they
// claim no host evidence. The Android action is the fixture exec rewritten as
// the owner session's bounded describe command.
func (f *authzFixture) seedRecords(t *testing.T, store *machines.Store, owner auth.Principal) {
	t.Helper()
	ctx, db := f.ctx, f.db
	exec := func(q string, args ...any) {
		t.Helper()
		if _, e := db.ExecContext(ctx, q, args...); e != nil {
			t.Fatal("seed: ", e)
		}
	}
	marshal := func(v any) string {
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return string(raw)
	}
	op := func(action string) string {
		id := authzHex(t)
		exec(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state) VALUES($1,$2,$3,$1,decode(repeat('a',64),'hex'),'{}')`, id, f.projectA, action)
		return id
	}

	// A second running machine owns the checkpoint (and the snapshot source).
	m, _, e := store.Create(ctx, f.owner.id, f.projectA, "matrix-checkpoint-machine", f.template)
	if e != nil {
		t.Fatal("checkpoint machine", e)
	}
	command, e := store.NextCommand(ctx, f.nodeCert)
	if e != nil || command == nil || command.MachineID != m.ID {
		t.Fatal("checkpoint machine start command", e)
	}
	if _, e = store.AckCommand(ctx, f.nodeCert, command.OperationID, command.SHA256()); e != nil {
		t.Fatal(e)
	}
	report := terminalRuntimeReport(*command, "running", true)
	report.ReportKey = strings.Repeat("4", 32)
	if _, _, e = store.ObserveRuntime(ctx, f.nodeCert, report); e != nil {
		t.Fatal(e)
	}
	checkpoint, _, e := store.Suspend(ctx, f.owner.id, f.projectA, m.ID, "fixture-checkpoint")
	if e != nil {
		t.Fatal("checkpoint", e)
	}
	f.resources["checkpoint"] = checkpoint.ID
	f.resources["checkpoint-machine"] = m.ID

	// A ready snapshot of that machine and a pending publication of it on the
	// handler's configured backend.
	snapshot, create := authzHex(t), op("snapshot.create")
	now := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond)
	c := hostruntime.SnapshotCommand{Version: 1, Action: "create", OperationID: create, SnapshotID: snapshot, ProjectID: f.projectA, SourceMachineID: m.ID, SourceGeneration: 1, SourceAssignmentID: authzHex(t), SourceAssignmentEpoch: 1, SourceStartOperationID: command.OperationID, SourceStartCommandSHA256: command.SHA256(), DiskOwnerOperationID: command.OperationID, SourceNodeID: "node-a", SourceNodeGenerationSHA256: strings.Repeat("a", 64), StopOperationID: authzHex(t), ShutdownEvidenceSHA256: strings.Repeat("a", 64), QualifiedProfileSHA256: strings.Repeat("a", 64), ArtifactPolicyID: f.policy, KernelSHA256: strings.Repeat("4", 64), RootFSSHA256: strings.Repeat("5", 64), DataDiskSHA256: strings.Repeat("6", 64), IssuedAt: now}
	manifest := hostruntime.SnapshotManifest{Version: 1, Command: c, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("a", 64)}, Data: hostruntime.SnapshotDisk{Bytes: 128 << 20, SHA256: strings.Repeat("b", 64)}, CreatedAt: now}
	if !manifest.Valid() {
		t.Fatal("invalid snapshot fixture manifest")
	}
	exec(`INSERT INTO disk_snapshots(id,project_id,source_machine_id,node_id,template_id,create_operation_id,state,command,manifest,manifest_sha256,created_at,ready_at) VALUES($1,$2,$3,'node-a',$4,$5,'ready',$6,$7,$8,$9,$9)`, snapshot, f.projectA, m.ID, f.template, create, marshal(c), marshal(manifest), manifest.SHA256(), now)
	f.seedSnapshotBacking(t, manifest)
	f.resources["snapshot"] = snapshot
	// Project B and the admin's home project are configured like A (machine
	// and publication quotas), so a foreign owner's or the platform admin's
	// refusal cannot come from its own project's missing quota rows alone:
	// the AdminMember routes are probed only by the admin, from its own
	// project (SEC-57). The admin's second project, bare, stays unconfigured
	// so a missing quota row is still probed for every route.
	for _, project := range []string{f.projectB, f.home} {
		if e = store.ConfigureQuota(ctx, f.admin.id, project, machines.Quota{Pool: "lab", Machines: 4, VCPUs: 10, MemoryMiB: 10000, DiskMiB: 10000}); e != nil {
			t.Fatal(e)
		}
	}
	exec(`INSERT INTO snapshot_publication_quotas(project_id,remote_mib,pending_limit) VALUES($1,4096,8),($2,4096,8),($3,4096,8)`, f.projectA, f.projectB, f.home)
	publication := authzHex(t)
	source := snapshotexport.SourceSpec{ProjectID: f.projectA, SnapshotID: snapshot, SourceManifestSHA256: manifest.SHA256(), Root: snapshotexport.DiskSpec{Bytes: manifest.Root.Bytes, SHA256: manifest.Root.SHA256}, Data: snapshotexport.DiskSpec{Bytes: manifest.Data.Bytes, SHA256: manifest.Data.SHA256}}
	exec(`INSERT INTO snapshot_publications(id,operation_id,project_id,snapshot_id,node_id,backend_id,backend_config_sha256,backend_scope,source_manifest_sha256,source_spec,remote_mib,staging_mib,state,issuer_user_id) VALUES($1,$2,$3,$4,'node-a','matrix',repeat('b',64),'local',$5,$6,256,40,'pending',$7)`, publication, op("snapshot.publish"), f.projectA, snapshot, manifest.SHA256(), marshal(source), f.owner.id)
	exec(`INSERT INTO snapshot_publication_reservations(publication_id,project_id,node_id,remote_mib,staging_mib) VALUES($1,$2,'node-a',256,40)`, publication, f.projectA)
	exec(`INSERT INTO snapshot_transfer_references(publication_id,snapshot_id,node_id,project_id) VALUES($1,$2,'node-a',$3)`, publication, snapshot, f.projectA)
	f.resources["publication"] = publication

	// The owner session's Android describe action on f.machine. It copies the
	// aged fixture exec's binding and timing, so it is readable but no longer
	// pending and does not hold the machine's one guest-operation slot.
	var raw []byte
	if e = db.QueryRowContext(ctx, `SELECT command_private FROM machine_execs WHERE id=$1`, f.resources["exec"]).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	var android guestexec.Command
	if e = json.Unmarshal(raw, &android); e != nil {
		t.Fatal(e)
	}
	android.Version, android.ExecID, android.AuthSessionID = 2, authzHex(t), owner.SessionID
	android.Android = &androidops.Request{Version: 1, DeviceID: f.machine, Action: "describe"}
	android.Argv, android.Env, android.Cwd, android.TimeoutMS, android.MaxOutputBytes = nil, nil, "", 30000, guestexec.MaxOutputBytes
	encoded, e := android.Canonical()
	if e != nil {
		t.Fatal("android command", e)
	}
	hash, e := android.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	exec(`INSERT INTO machine_execs(id,project_id,machine_id,requester_user_id,request_key,request_sha256,node_id,start_operation_id,assignment_id,command_sha256,issued_at,expires_at,private_until,command_private,request_window_unix) SELECT $2,project_id,machine_id,requester_user_id,'fixture-android',request_sha256,node_id,start_operation_id,assignment_id,$3,issued_at,expires_at,private_until,$4,request_window_unix FROM machine_execs WHERE id=$1`, f.resources["exec"], android.ExecID, hash, string(encoded))
	f.resources["android"] = android.ExecID

	// Every project the matrix probes from already used authzReusedKey for
	// every idempotent action, with a request no matrix body produces. A
	// refusal for an unknown or foreign id under that key must still be the
	// unknown answer, not the changed-request 409 the stored record would
	// give (SEC-58): ownership is checked before the idempotency record.
	for _, project := range []string{f.projectA, f.projectB, f.home, f.bare} {
		for _, action := range authzIdempotentActions {
			exec(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status) VALUES($1,$2,$3,$4,decode(repeat('b',64),'hex'),'{}','failed')`, authzHex(t), project, action, authzReusedKey)
		}
	}
}

// authzRequest is one synthetic HTTP request against the dispatcher.
type authzRequest struct {
	method, path, body string
	session            string // cookie value; empty omits the cookie
	origin             string // Origin header; empty omits it
	csrf               string // X-CSRF-Token; empty omits it
	contentType        string
	secFetchSite       string
	socket             string
	clientCert         *x509.Certificate // verified node client certificate
	timeout            time.Duration
}

type authzResult struct {
	status int
	body   string
}

func (r authzResult) String() string { return fmt.Sprintf("%d %s", r.status, r.body) }
func (r authzResult) code() string {
	var v struct {
		Error string `json:"error"`
	}
	json.Unmarshal([]byte(r.body), &v)
	return v.Error
}

func (f *authzFixture) do(t *testing.T, q authzRequest) authzResult {
	t.Helper()
	f.cases++
	r := httptest.NewRequest(q.method, authzOrigin+q.path, strings.NewReader(q.body))
	if r.TLS == nil {
		t.Fatal("request without TLS state")
	}
	if q.clientCert != nil {
		r.TLS = &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{q.clientCert}, VerifiedChains: [][]*x509.Certificate{{q.clientCert}}}
	}
	timeout := q.timeout
	if timeout == 0 {
		timeout = 20 * time.Second
	}
	ctx, cancel := context.WithTimeout(f.ctx, timeout)
	defer cancel()
	r = r.WithContext(ctx)
	if q.session != "" {
		r.AddCookie(&http.Cookie{Name: authzCookie, Value: q.session})
	}
	if q.origin != "" {
		r.Header.Set("Origin", q.origin)
	}
	if q.csrf != "" {
		r.Header.Set("X-CSRF-Token", q.csrf)
	}
	if q.contentType != "" {
		r.Header.Set("Content-Type", q.contentType)
	}
	if q.secFetchSite != "" {
		r.Header.Set("Sec-Fetch-Site", q.secFetchSite)
	}
	if q.socket != "" {
		r.Header.Set("Sec-WebSocket-Protocol", q.socket)
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", "websocket")
		r.Header.Set("Sec-WebSocket-Version", "13")
		r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	}
	w := httptest.NewRecorder()
	f.h.ServeHTTP(w, r)
	return authzResult{w.Code, strings.TrimSpace(w.Body.String())}
}

// authzReuseKey returns q with its idempotency key replaced by
// authzReusedKey, for a mutation whose body carries the matrix key.
func authzReuseKey(q authzRequest) (authzRequest, bool) {
	const key = `"key":"authz-matrix"`
	if !strings.Contains(q.body, key) {
		return q, false
	}
	q.body = strings.Replace(q.body, key, `"key":"`+authzReusedKey+`"`, 1)
	return q, true
}

// authzValues are path/body placeholder substitutions for one variant.
type authzValues struct{ project, machine, id, op string }

func authzUpgradeReview(route authzRoute) bool {
	return strings.HasPrefix(route.Path, authzHeartbeatPath) || route.Path == authzUpgradeAuthorizePath
}

func (f *authzFixture) render(route authzRoute, v authzValues) (string, string) {
	node := "node-a"
	if authzUpgradeReview(route) {
		node = hex32a
	}
	replacer := strings.NewReplacer("{project}", v.project, "{machine}", v.machine, "{id}", v.id, "{op}", v.op, "{user}", f.viewer.id, "{node}", node, "{policy}", f.policy, "{template}", f.template, "{fingerprint}", f.fingerprint, "{checkpoint}", f.resources["checkpoint"])
	return replacer.Replace(route.Path), replacer.Replace(route.Body)
}

func (f *authzFixture) real(route authzRoute, ghost string) authzValues {
	id := ghost
	if route.Resource != "" {
		var ok bool
		if id, ok = f.resources[route.Resource]; !ok {
			panic("missing fixture resource " + route.Resource)
		}
	}
	machine := f.machine
	if route.Machine != "" {
		var ok bool
		if machine, ok = f.resources[route.Machine]; !ok {
			panic("missing fixture machine " + route.Machine)
		}
	}
	return authzValues{f.projectA, machine, id, f.operation}
}

// request builds a well-formed browser request for a session; mutations carry
// the session's own CSRF token, the exact Origin and a JSON content type.
func (f *authzFixture) request(route authzRoute, v authzValues, session string) authzRequest {
	path, body := f.render(route, v)
	q := authzRequest{method: route.Method, path: path, body: body, session: session, socket: route.Socket}
	if route.mutation() {
		q.origin, q.contentType = authzOrigin, "application/json"
		if session != "" {
			q.csrf = auth.CSRF(session)
		}
	}
	if route.Socket != "" || strings.Contains(route.Path, "/terminals/") {
		q.origin = authzOrigin
	}
	if route.Stream {
		q.timeout = 2 * time.Second
	}
	return q
}

// authzUnknownAnswer is the exact answer every project route gives a
// non-member of {project} and an unknown or foreign machine/resource id. The
// project-scoped convention is 403 {"error":"unauthorized"} (membership,
// machine and sub-resource lookups share one refusal). Browser WebSocket
// upgrades collapse every refusal into 403 "<surface>_denied"; operation
// reads keep auth's 404 not_found, which they already answer for a
// non-member and an unknown operation alike.
func authzUnknownAnswer(route authzRoute) authzResult {
	switch {
	case strings.Contains(route.Path, "/operations/{op}"):
		return authzResult{404, `{"error":"not_found"}`}
	case route.Socket == terminalProtocol:
		return authzResult{403, `{"error":"terminal_denied"}`}
	case route.Socket == desktoprelay.BrowserProtocol:
		return authzResult{403, `{"error":"desktop_denied"}`}
	case route.Socket == filestreamrelay.BrowserProtocol:
		return authzResult{403, `{"error":"file_transfer_denied"}`}
	}
	return authzResult{403, `{"error":"unauthorized"}`}
}

// authzKnownDefects are isolation answers that differ from
// authzUnknownAnswer because of a product defect that is reported and
// scheduled but not fixed in the test change that found it. The entry matches
// one route, the listed actor/variant cases and one exact wrong answer only,
// so any other deviation on that route (for example a non-member of
// {project} getting the same answer) still fails. Following the SHAPEBOX_KNOWN_DEFECTS convention
// (docs/m5-transition-preflight-digest.md), a match is logged as KNOWN DEFECT
// and does not fail, unless SHAPEBOX_KNOWN_DEFECTS=fail. Unlike a
// whole-test skip, the rest of the matrix keeps running. An entry that no
// longer reproduces in every listed case fails the test, so the fix removes it.
var authzKnownDefects = map[string]struct {
	id     string
	cases  []string // "actor/variant" of the project-isolation phase
	answer authzResult
	detail string
}{
	// None open. SEC-56 (publication delete-revoke answered an unknown or
	// foreign id 409) was the first entry; it was removed with its fix.
}

func authzKnownDefect(t *testing.T, id, format string, args ...any) {
	t.Helper()
	if os.Getenv("SHAPEBOX_KNOWN_DEFECTS") == "fail" {
		t.Errorf("KNOWN DEFECT "+id+": "+format, args...)
		return
	}
	t.Logf("KNOWN DEFECT "+id+" (set SHAPEBOX_KNOWN_DEFECTS=fail to fail): "+format, args...)
}

// authzDigest fingerprints every table in the test schema.
func (f *authzFixture) digest(t *testing.T) map[string]string {
	t.Helper()
	rows, e := f.db.QueryContext(f.ctx, `SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema() AND table_type='BASE TABLE' ORDER BY table_name`)
	if e != nil {
		t.Fatal(e)
	}
	var tables []string
	for rows.Next() {
		var name string
		if e = rows.Scan(&name); e != nil {
			t.Fatal(e)
		}
		tables = append(tables, name)
	}
	rows.Close()
	out := make(map[string]string, len(tables))
	for _, name := range tables {
		// Shared rate-limit cells (0065) are request accounting, not
		// authorization state: authenticated mutations are charged to their
		// user's shared budget before the route authorizes them, exactly like
		// the in-process buckets (shared_limits.go).
		if name == "request_limit_cells" {
			continue
		}
		var sum string
		if e = f.db.QueryRowContext(f.ctx, `SELECT count(*)::text||':'||COALESCE(md5(string_agg(t::text, ',' ORDER BY t::text)),'') FROM "`+name+`" t`).Scan(&sum); e != nil {
			t.Fatal(name, e)
		}
		out[name] = sum
	}
	return out
}

// TestAuthorizationMatrixEveryBrowserAndNodeRoute enumerates every browser
// route in authzRoutes and every node route literal in the dispatcher, and
// asserts session, CSRF/Origin, project isolation, role and channel
// separation. All refusal phases must leave the database unchanged.
func TestAuthorizationMatrixEveryBrowserAndNodeRoute(t *testing.T) {
	f := newAuthzFixture(t)
	// Enable the administrator gate without offering a statement. A disabled
	// inbox returns 404 before it can exercise the non-admin refusals.
	if _, err := EnableTeardownApprovals(f.h, func(context.Context, []byte) error {
		t.Fatal("matrix must not start a teardown review")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Use a real running collection on a separately fenced machine.
	(&authzNodeMatrix{f: f, victim: map[string]authzNodeValues{}}).seedReboot(t)
	before := f.digest(t)
	ghostProject, ghostMachine, ghostID, ghostOp := authzHex(t), authzHex(t), authzHex(t), authzHex(t)
	ghost := authzValues{ghostProject, ghostMachine, ghostID, ghostOp}
	evil := []string{"https://evil.example", "null", "https://x.apps.preview.test", "http://console.control.test", "https://console.control.test:8443"}
	counts := map[string]int{}

	t.Run("anonymous", func(t *testing.T) {
		for _, route := range authzRoutes {
			if route.Class == authzPublic {
				continue
			}
			q := f.request(route, f.real(route, ghostID), "")
			if got := f.do(t, q); got.status != 401 {
				t.Errorf("%s without session: %s", route.name(), got)
			}
			q.session = "not-a-session-token"
			// Browser WebSocket upgrades collapse every authentication or
			// resource failure into one 403 "*_denied" answer.
			if got := f.do(t, q); got.status != 401 && !(route.Socket != "" && got.status == 403 && strings.HasSuffix(got.code(), "_denied")) {
				t.Errorf("%s with forged session: %s", route.name(), got)
			}
			counts["anonymous"] += 2
		}
	})

	t.Run("csrf-and-origin", func(t *testing.T) {
		for _, route := range authzRoutes {
			session := f.owner.token
			if route.Class == authzAdmin {
				session = f.admin.token
			}
			if route.Class == authzPublic {
				session = ""
			}
			base := f.request(route, f.real(route, ghostID), session)
			for _, origin := range evil {
				q := base
				q.origin = origin
				if got := f.do(t, q); got.status != 403 || got.code() != "invalid_origin" {
					t.Errorf("%s with Origin %q: %s", route.name(), origin, got)
				}
				counts["origin"]++
			}
			if strings.HasPrefix(route.Path, "/v1/oidc/") {
				continue // OIDC is not configured here; oidc_integration_test covers its Origin gate.
			}
			if !route.mutation() && route.Socket == "" && !strings.Contains(route.Path, "/terminals/") {
				continue
			}
			type variant struct {
				name string
				edit func(*authzRequest)
				want int
				code string
			}
			variants := []variant{{"missing Origin", func(q *authzRequest) { q.origin = "" }, 403, "invalid_origin"}}
			if route.mutation() || route.Socket != "" {
				variants = append(variants, variant{"cross-site fetch metadata", func(q *authzRequest) { q.secFetchSite = "cross-site" }, 403, "invalid_origin"})
			}
			if route.mutation() {
				variants = append(variants, variant{"form content type", func(q *authzRequest) { q.contentType = "text/plain" }, 415, "json_required"})
				if route.Class != authzPublic {
					variants = append(variants,
						variant{"missing CSRF", func(q *authzRequest) { q.csrf = "" }, 403, "invalid_csrf"},
						variant{"another session's CSRF", func(q *authzRequest) { q.csrf = auth.CSRF(f.viewer.token) }, 403, "invalid_csrf"},
						variant{"raw session token as CSRF", func(q *authzRequest) { q.csrf = q.session }, 403, "invalid_csrf"},
					)
				}
			}
			for _, v := range variants {
				q := base
				v.edit(&q)
				got := f.do(t, q)
				if got.status != v.want || got.code() != v.code {
					t.Errorf("%s with %s: %s", route.name(), v.name, got)
				}
				counts["csrf"]++
			}
		}
	})

	t.Run("admin-routes-refuse-non-admins", func(t *testing.T) {
		for _, route := range authzRoutes {
			if route.Class != authzAdmin {
				continue
			}
			for _, s := range []authzSession{f.owner, f.viewer, f.foreign} {
				got := f.do(t, f.request(route, f.real(route, ghostID), s.token))
				counts["admin"]++
				if got.status != 401 && got.status != 403 {
					t.Errorf("%s by non-admin: %s", route.name(), got)
				}
			}
		}
	})

	// Unknown and foreign identifiers answer exactly authzUnknownAnswer(route)
	// on every project route: a non-member of {project} (real or random
	// project), an authorized actor naming a project-A machine/resource from
	// its own project, the same actor naming a random id, and the owner of A
	// naming a random id in A. A foreign resource is therefore
	// indistinguishable from a nonexistent one, and a missing row is never a
	// retryable 503 (finding F1).
	t.Run("project-isolation", func(t *testing.T) {
		reproduced := map[string]bool{}
		defer func() {
			for name, d := range authzKnownDefects {
				if len(d.cases) == 0 {
					t.Errorf("known defect %s on %s lists no cases", d.id, name)
				}
				for _, c := range d.cases {
					if !reproduced[name+" by "+c] {
						t.Errorf("known defect %s no longer reproduces on %s by %s; remove the case or the entry from authzKnownDefects", d.id, name, c)
					}
				}
			}
		}()
		for _, route := range authzRoutes {
			if route.Class != authzProject {
				continue
			}
			scoped := strings.Contains(route.Path, "{machine}") || strings.Contains(route.Path, "{id}") || strings.Contains(route.Path, "{op}")
			want := authzUnknownAnswer(route)
			check := func(actor, variant string, got authzResult) {
				counts["isolation"]++
				if got == want {
					return
				}
				if d, ok := authzKnownDefects[route.name()]; ok && got == d.answer && slices.Contains(d.cases, actor+"/"+variant) {
					reproduced[route.name()+" by "+actor+"/"+variant] = true
					authzKnownDefect(t, d.id, "%s by %s (%s ids): %s, want %s: %s", route.name(), actor, variant, got, want, d.detail)
					return
				}
				t.Errorf("%s by %s (%s ids): %s, want %s", route.name(), actor, variant, got, want)
			}
			type variant struct {
				name string
				v    authzValues
			}
			type actor struct {
				name     string
				s        authzSession
				project  string
				variants []string
			}
			actors := []actor{
				{"foreign owner", f.foreign, f.projectB, []string{"real", "ghost", "cross-real", "cross-ghost"}},
				{"platform admin", f.admin, f.home, []string{"real", "ghost", "cross-real", "cross-ghost"}},
				{"platform admin (bare project)", f.admin, f.bare, []string{"cross-real", "cross-ghost"}},
				{"project owner", f.owner, f.projectA, []string{"own-ghost"}},
			}
			if route.AdminMember {
				// The owner of A is not a platform admin; the platform
				// admin is probed with its own projects instead, the home
				// project having the quota rows A has.
				actors = actors[:3]
				actors[1].variants = append(actors[1].variants, "own-ghost")
				actors[2].variants = append(actors[2].variants, "own-ghost")
			}
			for _, a := range actors {
				real := f.real(route, ghostID)
				byName := map[string]authzValues{
					"real":        real,
					"ghost":       ghost,
					"cross-real":  {a.project, real.machine, real.id, real.op},
					"cross-ghost": {a.project, ghost.machine, ghost.id, ghost.op},
					"own-ghost":   {a.project, ghost.machine, ghost.id, ghost.op},
				}
				for _, name := range a.variants {
					if strings.HasSuffix(name, "ghost") && name != "ghost" && !scoped {
						continue
					}
					if name == "cross-real" && !scoped {
						continue
					}
					q := f.request(route, byName[name], a.s.token)
					check(a.name, name, f.do(t, q))
					if reused, ok := authzReuseKey(q); ok {
						check(a.name, name+" reused-key", f.do(t, reused))
					}
				}
			}
		}
	})

	t.Run("viewer-mutations", func(t *testing.T) {
		for _, route := range authzRoutes {
			if route.Class != authzProject || !route.mutation() {
				continue
			}
			q := f.request(route, f.real(route, ghostID), f.viewer.token)
			got := f.do(t, q)
			counts["viewer"]++
			if got.status != 403 {
				t.Errorf("%s by viewer: %s", route.name(), got)
			}
		}
	})

	t.Run("admin-member-routes-refuse-non-admin-owner", func(t *testing.T) {
		for _, route := range authzRoutes {
			if !route.AdminMember {
				continue
			}
			got := f.do(t, f.request(route, f.real(route, ghostID), f.owner.token))
			counts["admin-member"]++
			if got.status != 403 {
				t.Errorf("%s by non-admin owner: %s", route.name(), got)
			}
		}
	})

	t.Run("node-identity-is-not-a-browser-session", func(t *testing.T) {
		for _, route := range authzRoutes {
			if route.Class == authzPublic {
				continue
			}
			q := f.request(route, f.real(route, ghostID), "")
			q.clientCert = f.nodeCert
			q.origin = authzOrigin
			if got := f.do(t, q); got.status != 401 {
				t.Errorf("%s with node client certificate: %s", route.name(), got)
			}
			counts["node-to-browser"]++
		}
	})

	nodePaths := authzNodePaths(t)
	t.Run("browser-credentials-are-not-node-identity", func(t *testing.T) {
		for _, path := range nodePaths {
			protocol, socket := authzNodeSockets[path]
			base := authzRequest{method: "POST", path: path, body: authzEmpty, contentType: "application/json"}
			if socket {
				base = authzRequest{method: "GET", path: path, socket: protocol}
			}
			for _, v := range []struct {
				name string
				edit func(*authzRequest)
			}{
				{"browser session", func(q *authzRequest) {
					q.session, q.origin, q.csrf = f.owner.token, authzOrigin, auth.CSRF(f.owner.token)
				}},
				{"browser cookie only", func(q *authzRequest) { q.session = f.admin.token }},
				{"node certificate plus browser cookie", func(q *authzRequest) { q.session, q.clientCert = f.owner.token, f.nodeCert }},
				{"node certificate plus Origin", func(q *authzRequest) { q.origin, q.clientCert = authzOrigin, f.nodeCert }},
				{"no client certificate", func(q *authzRequest) {}},
			} {
				if v.name == "no client certificate" && authzNodeRedeemPaths[path] {
					continue // token-authenticated; covered by enrollment tests
				}
				q := base
				v.edit(&q)
				got := f.do(t, q)
				counts["browser-to-node"]++
				want, code := 403, "machine_credentials_required"
				if socket || v.name == "no client certificate" {
					want, code = 401, "node_identity_required"
				}
				if got.status != want || got.code() != code {
					t.Errorf("%s %s with %s: %s", base.method, path, v.name, got)
				}
			}
		}
	})

	after := f.digest(t)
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
		t.Errorf("refused requests changed persistent state in tables %v", changed)
	}

	// Authorized probes run last because they may mutate the fixture. They
	// prove each matrix entry is a live route (not a router 404/405) and that
	// the refusals above are not the only possible answer. AdminMember routes
	// are probed by the platform admin after it is granted membership of A.
	// A 404 is refused unless authzProbeNotFound documents it (SEC-17): the
	// router answers an unrouted path 404 not_found, so a removed or
	// mis-routed entry must not pass as a "non-gate" answer.
	if _, e := f.svc.Provision(f.ctx, f.admin.token, authzHex(t), "member.set", auth.ProvisionSpec{ProjectID: f.projectA, UserID: f.admin.id, Role: "admin"}, ""); e != nil {
		t.Fatal(e)
	}
	// Run with the platform admin a member of A, so an AdminMember route's
	// unregistered method is probed by an actor its handler authorizes.
	t.Run("methods-match-dispatcher", func(t *testing.T) { f.methodsMatchDispatcher(t, counts) })
	t.Run("valid-body-decisions", func(t *testing.T) { f.validBodyDecisions(t, counts) })
	t.Run("viewer-view-desktop", func(t *testing.T) { f.viewerViewDesktop(t, counts) })
	t.Run("authorized-probes", func(t *testing.T) {
		ordered := append([]authzRoute(nil), authzRoutes...)
		// Reads first, then mutations, then the ones that retire the fixture
		// machine or node so the other probes still see a running machine.
		rank := func(r authzRoute) int {
			switch {
			case !r.mutation():
				return 0
			// Draining the node would answer every later admission
			// no_capacity before it reached its handler.
			case strings.HasSuffix(r.Path, "/stop") || strings.HasSuffix(r.Path, "/delete") || strings.HasSuffix(r.Path, "/suspend") || r.Path == "/v1/nodes/{node}/revoke" || r.Path == "/v1/node-artifact-policies/{policy}/revoke" || r.Path == "/v1/nodes/{node}/maintenance-mode" || r.Path == "/v1/admin/users/{user}/disable":
				return 2
			}
			return 1
		}
		sort.SliceStable(ordered, func(i, j int) bool { return rank(ordered[i]) < rank(ordered[j]) })
		success := 0
		for _, route := range ordered {
			if route.Class == authzPublic || route.NoOwnerProbe {
				continue
			}
			session := f.owner.token
			if route.Class == authzAdmin || route.AdminMember {
				session = f.admin.token
			}
			q := f.request(route, f.real(route, ghostID), session)
			if authzUpgradeReview(route) {
				// Without independent issuer evidence a valid request must
				// return 404. Require the handler-specific 400 as well so
				// removing the route cannot pass the matrix (SEC-17).
				if disabled := f.do(t, q); disabled.status != 404 || disabled.code() != "not_found" {
					t.Errorf("%s without a reviewer: %s", route.name(), disabled)
				}
				counts["disabled"]++
				q.body = authzEmpty
			}
			got := f.do(t, q)
			if route.Path == authzTeardownPath && (got.status != 409 || got.code() != "conflict") {
				t.Errorf("%s without an active review: %s", route.name(), got)
			}
			if authzUpgradeReview(route) && (got.status != 400 || got.code() != "invalid_request") {
				t.Errorf("%s malformed probe: %s", route.name(), got)
			}
			counts["authorized"]++
			switch got.code() {
			case "method_not_allowed", "invalid_origin", "invalid_csrf", "json_required", "query_not_supported":
				t.Errorf("%s authorized probe hit a gate: %s", route.name(), got)
			case "unauthorized":
				// Every {id} route names a real Resource or a documented
				// ghost id (TestAuthzMatrixCoversEveryDispatcherRoute).
				if route.ProbeMayRefuse == "" {
					t.Errorf("%s authorized probe refused: %s", route.name(), got)
				}
			}
			if got.status == 404 {
				if _, ok := authzProbeNotFound[route.name()]; !ok {
					t.Errorf("%s authorized probe answered 404 (removed or mis-routed route?): %s", route.name(), got)
				}
			}
			if got.status == 401 || got.status == 405 || got.status == 415 {
				t.Errorf("%s authorized probe: %s", route.name(), got)
			}
			if got.status < 300 {
				success++
			}
			t.Logf("authorized %-100s %.160s", route.name(), got)
		}
		t.Logf("authorized probes with 2xx: %d", success)
	})

	routes := map[authzClass]int{}
	for _, r := range authzRoutes {
		routes[r.Class]++
	}
	t.Logf("routes: %d browser (%d public, %d session, %d project, %d admin), %d node; cases %d by phase %v", len(authzRoutes), routes[authzPublic], routes[authzSessionRoute], routes[authzProject], routes[authzAdmin], len(nodePaths), f.cases, counts)
}
