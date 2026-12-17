//go:build integration

package machines

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
)

// Keep the ticket, CSR and certificate in the SQL process. The Linux
// fixture supplies the locked installation and original challenge receipt.
func jointTicketNode(t *testing.T, ctx context.Context, db *sql.DB, send, receive func(any)) (enrolledTeardownNode, jointtest.Qualification) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := db.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','admin@example.test','unused',true),('operator','operator@example.test','unused',false)`)
	must(err)
	_, err = db.ExecContext(ctx, `INSERT INTO projects(id,name) VALUES($1,'Teardown')`, execProject)
	must(err)
	_, err = db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'operator','operator')`, execProject)
	must(err)
	ca, key, err := nodepki.GenerateCA()
	must(err)
	issuer, err := nodepki.NewIssuer(ca, key)
	must(err)
	nodes := enrollment.NewStore(db, issuer)
	ticket, err := nodes.Issue(ctx, "admin", "lab", "teardown-fixture", time.Minute)
	must(err)
	send(ticket.ReservedNodeID)
	var baseline teardownproof.Installation
	receive(&baseline)
	installation := jointInstallationPins(t, baseline, ticket.ReservedNodeID)
	_, request, err := nodepki.GenerateAgentCSR()
	must(err)
	want := enrollment.TicketExpectation{TicketID: ticket.ID, ReservedNodeID: ticket.ReservedNodeID, Pool: ticket.Pool, RequestKey: "teardown-fixture", TTL: time.Minute, ExpiresAt: ticket.ExpiresAt, CSRPEM: request}
	csr, err := nodepki.ParseCSR(request)
	must(err)
	hash := sha256.Sum256(csr.Raw)
	identity, err := nodes.Redeem(ctx, ticket.Token, request)
	must(err)
	block, _ := pem.Decode(identity.CertificatePEM)
	if block == nil {
		t.Fatal("missing certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	must(err)
	send("enrolled")
	var g hostruntime.HostGeneration
	receive(&g)
	shape := runtimeprofile.Legacy()
	if !g.ValidQualificationGeneration() || g.ResourceEnvelope == nil || g.RuntimeProfile == nil || *g.RuntimeProfile != shape || g.RuntimeProfileSHA256 != shape.SHA256() {
		t.Fatal("invalid Linux qualification generation or runtime profile")
	}
	generation := g.SHA256()
	policy, err := nodes.ApproveArtifacts(ctx, "admin", "lab", strings.Repeat("2", 32), *g.Artifacts)
	must(err)
	capabilities, err := json.Marshal(map[string]any{
		"host_generation_sha256":             generation,
		"runtime_profiles_generation_sha256": generation,
		"runtime_profiles":                   []string{shape.SHA256()},
	})
	must(err)
	node, err := nodes.Heartbeat(ctx, cert, 1, capabilities)
	must(err)
	if node.ID != ticket.ReservedNodeID {
		t.Fatal("heartbeat identity differs from reservation")
	}
	q, err := nodes.Challenge(ctx, cert, strings.Repeat("3", 32), generation)
	must(err)
	send(struct {
		ID       string
		IssuedAt time.Time
	}{q.ID, q.IssuedAt.UTC()})
	var qual jointtest.Qualification
	receive(&qual)
	r := qual.Receipt
	if qual.NodeID != ticket.ReservedNodeID || qual.Public == "" || !r.ValidQualificationEvidence() ||
		r.OperationID != q.ID || r.GenerationSHA256 != generation ||
		!r.StartedAt.Equal(q.IssuedAt.Add(time.Millisecond)) || !r.CompletedAt.Equal(r.StartedAt.Add(time.Millisecond)) {
		t.Fatal("Linux qualification does not match the issued challenge")
	}
	raw, err := json.Marshal(r)
	must(err)
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	waitForLinuxTime(t, ctx, "qualification", r.CompletedAt)
	accepted, err := nodes.AcceptQualification(ctx, cert, r)
	must(err)
	if accepted.ChallengeID != q.ID || accepted.Epoch != q.Epoch || accepted.GenerationSHA256 != generation || accepted.ReceiptSHA256 != digest {
		t.Fatal("qualification acceptance differs from Linux receipt or challenge")
	}
	accepted.AcceptedAt = accepted.AcceptedAt.UTC()
	accepted.ValidUntil = accepted.ValidUntil.UTC()
	send(accepted)

	s := NewStore(db)
	auditSigner(t, s)
	pinPolicy := g.ResourceEnvelope.PolicySHA256()
	must(s.ConfigureCapacity(ctx, "admin", ticket.ReservedNodeID, Capacity{VCPUs: 2, MemoryMiB: 1536, DiskMiB: g.ResourceEnvelope.Fleet.DiskMiB, ResourcePolicySHA256: &pinPolicy}))
	must(s.ConfigureQuota(ctx, "admin", execProject, Quota{Pool: "lab", Machines: 2, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}))
	template := admissionTemplate(t, s, ctx, policy.ID, TemplateSpec{
		Name: "minimal", Pool: "lab", ArtifactPolicyID: policy.ID, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(),
		VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512,
	})
	pin := teardownEnrollmentPin{
		Issuer: "admin", TicketID: ticket.ID, NodeID: ticket.ReservedNodeID, TTLSeconds: 60,
		CSRSHA256: hex.EncodeToString(hash[:]), Certificate: sha256.Sum256(cert.Raw),
		ChallengeID: q.ID, ReceiptSHA256: digest, GenerationSHA256: generation, InstallPlanSHA256: baseline.PlanDigest,
	}
	return enrolledTeardownNode{installation: installation, store: s, nodes: nodes, cert: cert, template: template, receipt: r, want: want, pin: pin}, qual
}
