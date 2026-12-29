package executiongrant

// SEC-15 part 4: the grant families with no restart-replay test before this
// part (checkpoint executions outside the preparation families, snapshot
// export, publication-restore abort, reboot collection, inventory preparation
// and prepared retirement, qualification provenance, warm file-stream lookup
// and release). A grant carries no nonce, so a replay is refused by the
// helper's journal or session (see the hostruntime and localhelper SEC-15
// part 4 tests); what the grant itself must guarantee is that it authorizes
// exactly one family, one command hash, one node, one node generation and one
// operation (the owner is inside the command hash). This test is the
// cross-family matrix at the primitive: every scope in the package, signed
// as a valid grant over the same bound fields, is offered to every part 4
// verifier, and only the verifier's own scope accepts it.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestfilestream"
)

// sec15AllScopes lists every scope constant in the package. The test parses
// the package source and fails if a scope constant is added without being
// listed here.
var sec15AllScopes = []string{
	Scope, StopScope, DeleteScope, ExecScope, FileScope, PTYScope, PTYDiscoveryScope,
	ExecJobStartScope, ExecJobObserveScope, ExecJobCancelScope, ExecRetirementScope,
	FileStreamDiscoveryScope, FileStreamPrepareScope, FileStreamWriteScope, FileStreamCommitScope, FileStreamReadScope, FileStreamLookupScope, FileStreamReleaseScope,
	FileStreamWarmLookupScope, FileStreamWarmReleaseScope,
	DesktopDiscoveryScope, DesktopOpenScope, DesktopRenewScope,
	PreviewDiscoveryScope, PreviewOpenScope, PreviewRenewScope,
	SnapshotCreateScope, SnapshotDeleteScope, SnapshotExportBeginScope, SnapshotExportReadScope, SnapshotExportReleaseScope,
	PublicationRestoreBeginScope, PublicationRestoreWriteScope, PublicationRestoreSealScope, PublicationRestoreAbortScope,
	RebootPreparationScope, RebootPreparedRetirementScope, RebootRetirementScope, RebootCollectionScope,
	QualificationProvenanceAcceptScope,
	OrdinaryResumeRecoveryRepairPrepareScope, OrdinaryResumeRecoveryRepairScope, OrdinaryResumeCleanupPrepareScope, OrdinaryResumeCleanupScope,
	OrdinaryResumeDisposalPrepareScope, OrdinaryResumeDisposalScope, OrdinaryResumeRecoveryPrepareScope, OrdinaryResumeRecoveryScope,
	CheckpointTransitionAmbiguousPrepareScope, CheckpointTransitionAmbiguousScope, CheckpointTransitionAmbiguousDisposalPrepareScope, CheckpointTransitionAmbiguousDisposalScope,
	CheckpointTransitionDisposalPrepareScope, CheckpointTransitionDisposalScope, CheckpointTransitionPredecessorDisposalPrepareScope, CheckpointTransitionPredecessorDisposalScope,
	CheckpointTransitionOwnershipObservationScope, CheckpointTransitionCleanupScope, CheckpointTransitionCollectScope,
	CheckpointTransitionTerminalPrepareScope, CheckpointTransitionTerminalScope, CheckpointTransitionResumeScope, CheckpointTransitionPrepareScope,
	CheckpointDiscoveryScope, CheckpointSuspendScope, CheckpointResumeScope, CheckpointCollectScope, CheckpointCleanupScope,
	CheckpointRecoveryProbeScope, CheckpointResumeRefusalProbeScope, CheckpointSuspendRecoveryProbeScope, CheckpointDamageProbeScope, CheckpointDamageFenceScope, CheckpointDamageEvidenceScope, CheckpointCleanupInspectionScope, CheckpointDamageRecoveryScope, CheckpointSuspendAbortScope, CheckpointSuspendResidueDisposalScope, CheckpointAbortScope,
	CheckpointResumeDisposalScope, CheckpointResumeDisposalPrepareScope, CheckpointResumeRetirementScope, CheckpointResumeRetirementPrepareScope,
	CheckpointColdRecoveryScope, CheckpointColdDisposalScope, CheckpointColdLaunchRecoveryScope, CheckpointColdContainedRecoveryScope,
}

// sec15DeclaredScopes returns the value of every string constant whose name
// ends in Scope in the package's non-test sources.
func sec15DeclaredScopes(t *testing.T) map[string]bool {
	t.Helper()
	entries, e := os.ReadDir(".")
	if e != nil {
		t.Fatal(e)
	}
	out := map[string]bool{}
	fs := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, e := parser.ParseFile(fs, name, nil, 0)
		if e != nil {
			t.Fatal(e)
		}
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, spec := range g.Specs {
				v := spec.(*ast.ValueSpec)
				for i, id := range v.Names {
					if !strings.HasSuffix(id.Name, "Scope") || i >= len(v.Values) {
						continue
					}
					lit, ok := v.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						t.Fatal("scope constant is not a string literal", id.Name)
					}
					value, e := strconv.Unquote(lit.Value)
					if e != nil {
						t.Fatal(e)
					}
					if out[value] {
						t.Fatal("duplicate scope value", value)
					}
					out[value] = true
				}
			}
		}
	}
	return out
}

// sec15Binding is what one verifier binds: a command hash, node, node
// generation, operation and (warm file stream only) a transfer id.
type sec15Binding struct{ hash, node, generation, operation, transfer string }

// sec15Payload builds a valid payload of scope over b, with the scope's own
// id fields set, so that a refusal by another verifier is a refusal of the
// family and not of a malformed grant.
func sec15Payload(t *testing.T, s *Signer, scope string, b sec15Binding, now time.Time) Grant {
	t.Helper()
	id := strings.Repeat("7", 32)
	p := Payload{Version: 1, Scope: scope, KeyID: s.KeyID(), CommandSHA256: b.hash, NodeID: b.node, NodeGenerationSHA256: b.generation, OperationID: b.operation, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
	switch scope {
	case PreviewDiscoveryScope:
		p.PreviewRouteID = id
	case PreviewOpenScope, PreviewRenewScope:
		p.PreviewRouteID, p.PreviewAttachmentID = id, id
	case DesktopDiscoveryScope:
		p.DesktopSessionID = id
	case DesktopOpenScope, DesktopRenewScope:
		p.DesktopSessionID, p.DesktopAttachmentID = id, id
	case FileStreamDiscoveryScope, FileStreamPrepareScope, FileStreamWriteScope, FileStreamCommitScope, FileStreamReadScope, FileStreamLookupScope, FileStreamReleaseScope, FileStreamWarmLookupScope, FileStreamWarmReleaseScope:
		p.FileTransferID = b.transfer
		if p.FileTransferID == "" {
			p.FileTransferID = id
		}
	case StopScope:
		p.StopOperationID = id
	case DeleteScope:
		p.DeleteOperationID = id
	case ExecScope, ExecRetirementScope, ExecJobStartScope, ExecJobObserveScope, ExecJobCancelScope:
		p.ExecOperationID = id
	case FileScope:
		p.FileOperationID = id
	case PTYScope:
		p.PTYSessionID = id
	}
	g := Grant{Payload: p, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(p)))}
	if Verify(s.PublicKey(), g, now) != nil {
		t.Fatalf("fixture grant for %s is not valid", scope)
	}
	return g
}

// sec15Verifier is one part 4 verifier with the exact binding it is called
// with in production.
type sec15Verifier struct {
	scope   string
	binding sec15Binding
	verify  func(public string, g Grant, b sec15Binding, now time.Time) error
}

func sec15Part4Verifiers(t *testing.T) []sec15Verifier {
	t.Helper()
	base := sec15Binding{strings.Repeat("a", 64), "node-a", strings.Repeat("b", 64), strings.Repeat("c", 32), ""}
	var out []sec15Verifier
	checkpoint := func(scope string) {
		out = append(out, sec15Verifier{scope, base, func(public string, g Grant, b sec15Binding, now time.Time) error {
			return VerifyCheckpointFor(public, g, scope, b.hash, b.node, b.generation, b.operation, now)
		}})
	}
	for _, scope := range []string{
		CheckpointDiscoveryScope, CheckpointSuspendScope, CheckpointResumeScope, CheckpointCollectScope, CheckpointCleanupScope,
		CheckpointRecoveryProbeScope, CheckpointResumeRefusalProbeScope, CheckpointSuspendRecoveryProbeScope, CheckpointDamageProbeScope, CheckpointDamageFenceScope, CheckpointDamageEvidenceScope, CheckpointCleanupInspectionScope, CheckpointDamageRecoveryScope, CheckpointSuspendAbortScope, CheckpointSuspendResidueDisposalScope, CheckpointAbortScope,
		CheckpointColdRecoveryScope, CheckpointColdDisposalScope, CheckpointColdLaunchRecoveryScope, CheckpointColdContainedRecoveryScope,
		CheckpointTransitionCleanupScope, CheckpointTransitionCollectScope, CheckpointTransitionOwnershipObservationScope, CheckpointTransitionResumeScope,
		RebootCollectionScope, RebootPreparedRetirementScope, RebootRetirementScope, QualificationProvenanceAcceptScope,
	} {
		checkpoint(scope)
	}
	for _, scope := range []string{SnapshotExportBeginScope, SnapshotExportReadScope, SnapshotExportReleaseScope} {
		scope := scope
		out = append(out, sec15Verifier{scope, base, func(public string, g Grant, b sec15Binding, now time.Time) error {
			return VerifySnapshotExportFor(public, g, scope, b.hash, b.node, b.generation, b.operation, now)
		}})
	}
	out = append(out, sec15Verifier{PublicationRestoreAbortScope, base, func(public string, g Grant, b sec15Binding, now time.Time) error {
		return VerifyPublicationRestoreAbortFor(public, g, b.hash, b.node, b.generation, b.operation, now)
	}})
	out = append(out, sec15Verifier{RebootPreparationScope, base, func(public string, g Grant, b sec15Binding, now time.Time) error {
		return VerifyRebootPreparationFor(public, g, b.hash, b.node, b.generation, b.operation, now)
	}})
	return out
}

func TestSEC15Part4EveryScopeIsRefusedByEveryOtherFamily(t *testing.T) {
	declared := sec15DeclaredScopes(t)
	if len(declared) != len(sec15AllScopes) {
		t.Fatal("scope list out of date: declared", len(declared), "listed", len(sec15AllScopes))
	}
	for _, s := range sec15AllScopes {
		if !declared[s] {
			t.Fatal("listed scope is not declared", s)
		}
	}
	seen := map[string]bool{}
	for _, s := range sec15AllScopes {
		if seen[s] {
			t.Fatal("duplicate scope value", s)
		}
		seen[s] = true
	}
	s, other := testSigner(t), testSigner(t)
	now := time.Now().UTC()
	for _, v := range sec15Part4Verifiers(t) {
		accepted := 0
		for _, scope := range sec15AllScopes {
			g := sec15Payload(t, s, scope, v.binding, now)
			err := v.verify(s.PublicKey(), g, v.binding, now)
			if scope == v.scope {
				if err != nil {
					t.Fatalf("%s refused its own grant: %v", v.scope, err)
				}
				accepted++
			} else if err == nil {
				t.Fatalf("%s accepted a %s grant over the same command, node, generation and operation", v.scope, scope)
			}
		}
		if accepted != 1 {
			t.Fatal(v.scope, "accepted", accepted)
		}
	}
	// Warm file-stream lookup and release bind a request hash over their own
	// scope, the cleanup envelope and the expiry, plus the transfer id.
	w, wnow := warmFixture()
	for _, target := range []string{FileStreamWarmLookupScope, FileStreamWarmReleaseScope} {
		g, e := s.SignFileStreamWarm(target, w, wnow, wnow.Add(20*time.Second))
		if e != nil {
			t.Fatal(e)
		}
		b := sec15Binding{g.Payload.CommandSHA256, w.Target.NodeID, w.Target.NodeGenerationSHA256, w.Target.StartOperationID, w.Command.TransferID}
		accepted := 0
		for _, scope := range sec15AllScopes {
			x := sec15Payload(t, s, scope, b, wnow)
			x.Payload.ExpiresAt = g.Payload.ExpiresAt
			x.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(x.Payload)))
			err := VerifyFileStreamWarmFor(s.PublicKey(), x, target, w, wnow)
			if scope == target {
				if err != nil {
					t.Fatal(target, "refused its own grant", err)
				}
				accepted++
			} else if err == nil {
				t.Fatalf("%s accepted a %s grant", target, scope)
			}
		}
		if accepted != 1 {
			t.Fatal(target, "accepted", accepted)
		}
		if VerifyFileStreamWarmFor(other.PublicKey(), g, target, w, wnow) == nil {
			t.Fatal(target, "accepted another key")
		}
	}
}

// Each part 4 verifier binds every field: another command hash (which
// carries the owner), node, generation or operation is refused, and so is a
// payload changed after signing, another key, an expired grant and a grant
// issued too far in the future.
func TestSEC15Part4GrantBindsExactlyItsOperation(t *testing.T) {
	s, other := testSigner(t), testSigner(t)
	now := time.Now().UTC()
	for _, v := range sec15Part4Verifiers(t) {
		g := sec15Payload(t, s, v.scope, v.binding, now)
		if v.verify(s.PublicKey(), g, v.binding, now) != nil {
			t.Fatal(v.scope, "fixture")
		}
		for name, b := range map[string]sec15Binding{
			"hash":       {strings.Repeat("d", 64), v.binding.node, v.binding.generation, v.binding.operation, ""},
			"node":       {v.binding.hash, "node-b", v.binding.generation, v.binding.operation, ""},
			"generation": {v.binding.hash, v.binding.node, strings.Repeat("e", 64), v.binding.operation, ""},
			"operation":  {v.binding.hash, v.binding.node, v.binding.generation, strings.Repeat("f", 32), ""},
		} {
			if v.verify(s.PublicKey(), g, b, now) == nil {
				t.Fatalf("%s accepted another %s", v.scope, name)
			}
		}
		tampered := g
		tampered.Payload.OperationID = strings.Repeat("f", 32)
		if v.verify(s.PublicKey(), tampered, sec15Binding{v.binding.hash, v.binding.node, v.binding.generation, tampered.Payload.OperationID, ""}, now) == nil {
			t.Fatal(v.scope, "accepted a payload changed after signing")
		}
		if v.verify(other.PublicKey(), g, v.binding, now) == nil {
			t.Fatal(v.scope, "accepted another key")
		}
		if v.verify(s.PublicKey(), g, v.binding, g.Payload.ExpiresAt) == nil {
			t.Fatal(v.scope, "accepted at its expiry")
		}
		if v.verify(s.PublicKey(), g, v.binding, now.Add(-6*time.Second)) == nil {
			t.Fatal(v.scope, "accepted before its issue time")
		}
	}
	w, wnow := warmFixture()
	for _, scope := range []string{FileStreamWarmLookupScope, FileStreamWarmReleaseScope} {
		g, e := s.SignFileStreamWarm(scope, w, wnow, wnow.Add(20*time.Second))
		if e != nil || VerifyFileStreamWarmFor(s.PublicKey(), g, scope, w, wnow) != nil {
			t.Fatal(scope, e)
		}
		changes := map[string]func(*guestfilestream.WarmCleanup){
			"transfer":   func(x *guestfilestream.WarmCleanup) { x.Command.TransferID = strings.Repeat("9", 32) },
			"target":     func(x *guestfilestream.WarmCleanup) { x.Target.StartOperationID = strings.Repeat("9", 32) },
			"node":       func(x *guestfilestream.WarmCleanup) { x.Target.NodeID = "node-b" },
			"generation": func(x *guestfilestream.WarmCleanup) { x.Target.NodeGenerationSHA256 = strings.Repeat("9", 64) },
			"chain":      func(x *guestfilestream.WarmCleanup) { x.Chain[0].ManifestSHA256 = strings.Repeat("9", 64) },
		}
		for name, change := range changes {
			var x guestfilestream.WarmCleanup
			raw, _ := json.Marshal(w)
			if json.Unmarshal(raw, &x) != nil {
				t.Fatal("copy")
			}
			change(&x)
			if VerifyFileStreamWarmFor(s.PublicKey(), g, scope, x, wnow) == nil {
				t.Fatalf("%s accepted another %s", scope, name)
			}
		}
		later := g
		later.Payload.ExpiresAt = g.Payload.ExpiresAt.Add(-time.Second)
		if VerifyFileStreamWarmFor(s.PublicKey(), later, scope, w, wnow) == nil {
			t.Fatal(scope, "accepted a changed expiry")
		}
		if VerifyFileStreamWarmFor(s.PublicKey(), g, scope, w, g.Payload.ExpiresAt) == nil {
			t.Fatal(scope, "accepted at its expiry")
		}
		// The signed transfer id is bound on its own, not only through the
		// command hash: a payload validly signed by the same key with the
		// command's hash but another transfer id is refused. SignFileStreamWarm
		// never produces one; this is the check a signer that copies another
		// transfer's id would rely on.
		resigned := g
		resigned.Payload.FileTransferID = strings.Repeat("9", 32)
		resigned.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(resigned.Payload)))
		if Verify(s.PublicKey(), resigned, wnow) != nil || resigned.Payload.CommandSHA256 != g.Payload.CommandSHA256 {
			t.Fatal(scope, "fixture: re-signed payload is not a valid grant over the same hash")
		}
		if VerifyFileStreamWarmFor(s.PublicKey(), resigned, scope, w, wnow) == nil {
			t.Fatal(scope, "accepted a signed transfer id that is not the command's")
		}
	}
}

// The grant travels inside JSON request bodies. A grant encoded and decoded
// again keeps exactly its signed bytes, so the signature still binds every
// field a route reads. Refusing unknown fields (for example a `nonce`) and a
// second JSON value is each helper route's decoder, not this package: it is
// bound at the routes by TestSEC15Part4HelperRoutesBindExactlyTheirFamily
// (internal/localhelper), which a decoder mutant fails. A test of a decoder
// written here would bind nothing in the product.
func TestSEC15Part4GrantJSONRoundTripKeepsSignedBytes(t *testing.T) {
	s := testSigner(t)
	now := time.Now().UTC()
	g := sec15Payload(t, s, CheckpointAbortScope, sec15Binding{strings.Repeat("a", 64), "node-a", strings.Repeat("b", 64), strings.Repeat("c", 32), ""}, now)
	raw, _ := json.Marshal(g)
	var back Grant
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(&back); e != nil || Verify(s.PublicKey(), back, now) != nil || string(signingBytes(back.Payload)) != string(signingBytes(g.Payload)) {
		t.Fatal("round trip", e)
	}
}
