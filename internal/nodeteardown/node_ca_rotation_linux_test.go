package nodeteardown

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// OPS-36 / INS-01 §7.3. A node-local rebind does not supersede the
// installation receipt. Exercise the real credential file in the fixture
// layout with a separate agent state directory (no systemd or UID switch).
func TestPlanNodeCATrustReceipt(t *testing.T) {
	f := newFixture(t, fixtureOptions{})
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	newCA := func() ([]byte, *nodepki.Issuer) {
		t.Helper()
		ca, key, err := nodepki.GenerateCA()
		must(err)
		issuer, err := nodepki.LoadIssuer(ca, key)
		must(err)
		return ca, issuer
	}
	initial, old := newCA()
	target, next := newCA()
	const node = "0123456789abcdef0123456789abcdef"
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(initial)
	roots.AppendCertsFromPEM(target)
	var enrollments, rotations, acknowledgements atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ca, issuer := initial, old
		switch r.URL.Path {
		case "/v1/node-enrollments/redeem":
			enrollments.Add(1)
		case "/v1/nodes/rotate":
			rotations.Add(1)
			if len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].CheckSignatureFrom(old.Certificate()) != nil {
				t.Error("rotation requires the original leaf")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			ca, issuer = target, next
		case "/v1/nodes/rotate/ack":
			acknowledgements.Add(1)
			if len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].CheckSignatureFrom(next.Certificate()) != nil {
				t.Error("ack requires the rotated leaf")
				w.WriteHeader(http.StatusForbidden)
				return
			}
			fmt.Fprint(w, `{"acknowledged":true}`)
			return
		default:
			http.NotFound(w, r)
			return
		}
		var in map[string]string
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Error(err)
			return
		}
		csr, err := nodepki.ParseCSR([]byte(in["csr_pem"]))
		if err != nil {
			t.Error(err)
			return
		}
		leaf, _, err := issuer.Issue(csr, node, "lab")
		if err != nil {
			t.Error(err)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"node_id": node, "certificate_pem": string(leaf), "ca_pem": string(ca)})
	}))
	server.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	f.server = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	f.nodeCA = initial
	f.ip.NodeCA.SHA256, f.ip.ServerCA.SHA256 = sha(initial), sha(f.server)
	f.ip.CreatedAt = time.Now().UTC().Add(-time.Minute)
	f.ip.Snapshot.ObservedAt = f.ip.CreatedAt
	f.ip = serviceinstall.SealPlan(f.ip)
	must(serviceinstall.ValidatePlan(f.ip))
	f.complete()
	f.enroll(node)
	const path = cfg + "/node-ca.pem"
	receiptPath := f.host(fxData + "/service-install/complete.json")
	receipt := mustRead(t, receiptPath)
	done, err := serviceinstall.DecodeInstallCompletion(f.ip, receipt)
	must(err)
	original := f.record(path, 0600, true)
	found := false
	for _, r := range done.Files {
		if r.Path == path {
			found = r.Inode == original.Inode && r.Device == original.Device && r.SHA256 == sha(initial)
		}
	}
	baseline := f.mustBuild()
	if !found || !baseline.Applicable {
		t.Fatal("original CA missing from applicable installation")
	}
	// Hold the original open so even a filesystem that recycles inode numbers
	// immediately cannot disguise a replacement during the rollback check.
	source, err := os.Open(f.host(path))
	must(err)
	defer source.Close()
	config := nodeclient.Config{ServerURL: server.URL, ServerCAFile: f.host(cfg + "/server-ca.pem"), NodeCAFile: f.host(path), StateDirectory: t.TempDir() + "/state", TicketFile: f.host(cfg + "/ticket")}
	open := func() *nodeclient.Client {
		t.Helper()
		c, err := nodeclient.Open(config)
		must(err)
		t.Cleanup(func() { c.Close() })
		must(c.EnsureEnrolled(t.Context()))
		return c
	}
	open().Close()
	baselineRaw, err := Encode(baseline)
	must(err)
	review := nodeCAReview{Install: f.ip, Completion: receipt, Baseline: baselineRaw, Successor: target}
	step := func(name string) {
		t.Helper()
		req := nodeclient.TrustStageRequest{Step: name, StateDirectory: config.StateDirectory, NodeCAFile: config.NodeCAFile, Now: time.Now()}
		switch name {
		case nodepki.NodeTrustStepStage:
			req.CAPEM = target
		case nodepki.NodeTrustStepDemote, nodepki.NodeTrustStepDrop:
			id, err := nodepki.IdentityOf(old.Certificate())
			must(err)
			req.SPKISHA256 = fmt.Sprintf("%x", id.SPKISHA256)
		}
		before := f.record(path, 0600, true)
		plan, err := nodeclient.TrustStagePlanFor(req)
		must(err)
		_, err = nodeclient.TrustStageApply(req, plan.ToSHA256)
		must(err)
		open().Close()
		after := f.record(path, 0600, true)
		raw := mustRead(t, filepath.Join(config.StateDirectory, nodeclient.NodeCARebindFile))
		record, err := nodeclient.DecodeNodeCARebind(raw)
		must(err)
		if record.Step != name || record.FromSHA256 != before.SHA256 || sha(record.FromSet) != before.SHA256 || record.ToSHA256 != after.SHA256 {
			t.Fatalf("%s: rebind does not describe the observed file transition", name)
		}
		if plan.FromSHA256 != before.SHA256 || plan.ToSHA256 != after.SHA256 || after.Inode == original.Inode ||
			(name == nodepki.NodeTrustStepUnstage) != (after.SHA256 == original.SHA256) {
			t.Fatalf("%s: unexpected replacement or trust hash", name)
		}
		p := f.mustBuild()
		if p.Applicable || len(p.Unattributed) != 1 || !hasUnattributed(p, path, ReasonIdentityMismatch) ||
			p.Install.CompleteSHA256 != sha(receipt) || !bytes.Equal(mustRead(t, receiptPath), receipt) {
			t.Fatalf("%s: expected only original CA identity mismatch, got %+v", name, p.Unattributed)
		}
		if len(review.Steps) < 2 {
			refusal, err := Encode(p)
			must(err)
			review.Steps = append(review.Steps, nodeCAObservation{Before: before, After: after, Reviewed: mustJSON(plan), Rebind: raw, File: mustRead(t, config.NodeCAFile), Teardown: refusal, At: req.Now})
			if got, err := classifyNodeCADivergence(review); err != nil || got != name {
				t.Fatalf("%s comparison: %q, %v", name, got, err)
			}
		}
	}
	step(nodepki.NodeTrustStepStage)
	step(nodepki.NodeTrustStepUnstage)
	testNodeCAReviewRefusals(t, review)
	step(nodepki.NodeTrustStepStage)
	c := open()
	must(c.Rotate(t.Context()))
	c.Close()
	step(nodepki.NodeTrustStepDemote)
	step(nodepki.NodeTrustStepDrop)
	if enrollments.Load() != 1 || rotations.Load() != 1 || acknowledgements.Load() != 1 {
		t.Fatal("expected one enrollment, rotation and acknowledgement")
	}
}

func testNodeCAReviewRefusals(t *testing.T, review nodeCAReview) {
	t.Helper()
	base, err := Decode(review.Baseline)
	if err != nil {
		t.Fatal(err)
	}
	ca, ok := objectOf(base, cfg+"/node-ca.pem")
	if !ok {
		t.Fatal("missing CA in baseline")
	}
	refuse, err := Decode(review.Steps[0].Teardown)
	if err != nil {
		t.Fatal(err)
	}
	reseal := func(p Plan) []byte {
		p.Digest = p.digest()
		raw, err := Encode(p)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for name, change := range map[string]func(*nodeCAReview){
		"duplicate attribution": func(r *nodeCAReview) {
			p := base
			p.Objects = append(slices.Clone(p.Objects), ca)
			r.Baseline = reseal(p)
		},
		"contradictory refusal": func(r *nodeCAReview) {
			p := refuse
			p.Objects = append(slices.Clone(p.Objects), ca)
			r.Steps[0].Teardown = reseal(p)
		},
		"other node":   func(r *nodeCAReview) { p := refuse; p.CP.NodeID = fxNodeID; r.Steps[1].Teardown = reseal(p) },
		"another boot": func(r *nodeCAReview) { p := refuse; p.Host.BootID = fxFSUUID; r.Steps[1].Teardown = reseal(p) },
		"more drift": func(r *nodeCAReview) {
			p := refuse
			p.Unattributed = append(slices.Clone(p.Unattributed), Unattributed{Object: cfg + "/helper.json", Reason: ReasonIdentityMismatch, Type: "file"})
			r.Steps[0].Teardown = reseal(p)
		},
		"no steps":             func(r *nodeCAReview) { r.Steps = nil },
		"unstage alone":        func(r *nodeCAReview) { r.Steps = r.Steps[1:] },
		"another transition":   func(r *nodeCAReview) { r.Steps = append(r.Steps, r.Steps[0]) },
		"other CA":             func(r *nodeCAReview) { r.Successor = r.Steps[1].File },
		"unreviewed":           func(r *nodeCAReview) { r.Steps[0].Reviewed = nil },
		"replacement receipt":  func(r *nodeCAReview) { r.Completion = append(bytes.Clone(r.Completion), ' ') },
		"missing stage record": func(r *nodeCAReview) { r.Steps[0].Rebind = nil },
		"duplicate step": func(r *nodeCAReview) {
			r.Steps[0].Rebind = append([]byte(`{"step":"stage",`), r.Steps[0].Rebind[1:]...)
		},
		"replayed record":       func(r *nodeCAReview) { r.Steps[1].Rebind = r.Steps[0].Rebind },
		"stage file changed":    func(r *nodeCAReview) { r.Steps[0].File = r.Steps[1].File },
		"same inode":            func(r *nodeCAReview) { r.Steps[1].After.Inode = r.Steps[1].Before.Inode },
		"unlinked observations": func(r *nodeCAReview) { r.Steps[1].Before.Inode++ },
		"reordered steps":       func(r *nodeCAReview) { slices.Reverse(r.Steps) },
		"no refusal":            func(r *nodeCAReview) { r.Steps[0].Teardown = r.Baseline },
		"wrong time":            func(r *nodeCAReview) { r.Steps[1].At = r.Steps[0].At },
		"invented retirement": func(r *nodeCAReview) {
			rec, err := nodeclient.DecodeNodeCARebind(r.Steps[1].Rebind)
			if err != nil {
				t.Fatal(err)
			}
			rec.Removed = []string{r.Steps[0].Before.SHA256}
			r.Steps[1].Rebind = mustJSON(rec)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := review
			r.Steps = slices.Clone(review.Steps)
			change(&r)
			if got, err := classifyNodeCADivergence(r); err != errNodeCADivergence || got != "" {
				t.Fatalf("classified incomplete evidence: %q, %v", got, err)
			}
		})
	}
}
