//go:build integration

package machines

import (
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestbootstrap"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// Exercise the admission checks without a disk build. The scheduled test
// supplies the actual fenced restore, verified artifacts and installed key.
func TestRecoveryPublicationAdmission(t *testing.T) {
	s, db, ctx, _, snap, p, backend := publicationRestoreSourceFixture(t, false)
	if _, err := db.ExecContext(ctx, "UPDATE nodes SET state='Revoked', revoked_at=clock_timestamp() WHERE id='node-a'"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE node_certificates SET status='retired',overlap_until=NULL WHERE node_id='node-a'"); err != nil {
		t.Fatal(err)
	}
	ca, key, err := nodepki.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	issuer, err := nodepki.LoadIssuer(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	checkRecoveredAdmission(t, db, s.signer, issuer, cprecovery.ArtifactReference{
		PublicationID: p.ID, ProjectID: p.ProjectID, SnapshotID: snap.ID, Source: p.Source,
		ManifestVersion: 1, ManifestSHA256: strings.Repeat("e", 64), BackendID: backend.ID, BackendConfigSHA256: backend.ConfigSHA256, BackendScope: backend.Scope,
	}, nil, nil)
}

// The external integration package connects the worker without making
// machines depend on nodeclient. The certificate belongs to the worker.
type RecoveryDelivery func(*testing.T, *sql.DB, *Store, PublicationBackend) (string, *x509.Certificate, func(Command))

func checkRecoveredAdmission(t *testing.T, db *sql.DB, signer *executiongrant.Signer, issuer *nodepki.Issuer, ref cprecovery.ArtifactReference, reconstruct func(), delivery RecoveryDelivery) *Command {
	t.Helper()
	ctx := t.Context()
	s, err := NewStoreWithExecutionKeys(db, signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	backend := PublicationBackend{ID: ref.BackendID, ConfigSHA256: ref.BackendConfigSHA256, Scope: ref.BackendScope, Enabled: true}
	restore := func() (Machine, bool, error) {
		return s.RestorePublication(ctx, "operator", ref.ProjectID, ref.PublicationID, "recovery-import", backend)
	}
	if m, replay, err := restore(); !errors.Is(err, ErrNoCapacity) || replay || m.ID != "" {
		t.Fatal("restore before replacement capacity", err)
	}
	snap, err := s.GetSnapshot(ctx, "operator", ref.ProjectID, ref.SnapshotID)
	if err != nil || snap.Command.InitrdSHA256 == "" {
		t.Fatal("missing recovery boot policy", err)
	}
	var artifacts []byte
	if err := db.QueryRowContext(ctx, "SELECT manifest FROM node_artifact_policies WHERE id=$1", snap.Command.ArtifactPolicyID).Scan(&artifacts); err != nil {
		t.Fatal(err)
	}
	var target string
	var cert *x509.Certificate
	var run func(Command)
	if delivery != nil {
		target, cert, run = delivery(t, db, s, backend)
		if cert == nil || run == nil || target == snap.NodeID {
			t.Fatal("missing replacement worker")
		}
	} else {
		// Exercise the same store operations without a Linux client journal.
		nodes := enrollment.NewStore(db, issuer)
		ticket, err := nodes.Issue(ctx, "admin", "lab", "recovery-worker", 10*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		key, csr, err := nodepki.GenerateAgentCSR()
		if err != nil {
			t.Fatal(err)
		}
		defer clear(key)
		identity, err := nodes.Redeem(ctx, ticket.Token, csr)
		if err != nil || identity.NodeID != ticket.ReservedNodeID {
			t.Fatal("replacement enrollment", err)
		}
		target = identity.NodeID
		block, _ := pem.Decode(identity.CertificatePEM)
		if block == nil {
			t.Fatal("missing replacement certificate")
		}
		cert, err = x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := nodes.Heartbeat(ctx, cert, 1, []byte("{}")); err != nil {
			t.Fatal(err)
		}
	}
	if m, replay, err := restore(); !errors.Is(err, ErrNoCapacity) || replay || m.ID != "" {
		t.Fatal("placement before qualification", err)
	}
	// Simulate only the generation and qualification evidence used by admissionFixture.
	result, err := db.ExecContext(ctx, `UPDATE nodes SET reported_generation=repeat('d',64),qualification_epoch=1 WHERE id=$1 AND state='Validating' AND last_sequence>0`, target)
	if err != nil {
		t.Fatal(err)
	}
	if rows, err := result.RowsAffected(); err != nil || rows != 1 {
		t.Fatal("missing live replacement", err)
	}
	installFixtureQualification(t, db, ctx, target, strings.Repeat("b", 32), string(artifacts))
	if err := s.ConfigureCapacity(ctx, "admin", target, Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); err != nil {
		t.Fatal(err)
	}
	m, replay, err := restore()
	if err != nil || replay || m.NodeID != target || m.ID == snap.SourceMachineID {
		t.Fatal("replacement admission", err)
	}
	if again, replay, err := restore(); err != nil || !replay || again.ID != m.ID {
		t.Fatal("admission replay", err)
	}
	cmd, err := s.NextCommand(ctx, cert)
	if err != nil || cmd == nil || cmd.NodeID != target || cmd.MachineID != m.ID || cmd.Action != "machine.restore.publication" || cmd.Version != 4 {
		t.Fatal("replacement command", err)
	}
	spec, err := cmd.PublicationRestoreSpec()
	if err != nil || !spec.Valid() || spec.Source.SourceSpec() != ref.Source ||
		spec.Source.EffectiveManifestVersion() != ref.ManifestVersion || spec.Source.PublicationID != ref.PublicationID || spec.Source.PublicationManifestSHA256 != ref.ManifestSHA256 ||
		spec.Source.BackendID != backend.ID || spec.Source.BackendConfigSHA256 != backend.ConfigSHA256 ||
		spec.Source.BackendScope != backend.Scope {
		t.Fatal("restore differs from verified publication", err)
	}
	// Exercise the guest parser on the actual replacement command before
	// allowing import. This fixture never launches a guest.
	var pins hostruntime.RuntimeArtifacts
	if json.Unmarshal(cmd.Artifacts, &pins) != nil || pins.Initrd != snap.Command.InitrdSHA256 || pins.Kernel != snap.Command.KernelSHA256 {
		t.Fatal("replacement boot artifacts changed")
	}
	args, err := spec.Restore.Identity.KernelArgs()
	if err != nil {
		t.Fatal(err)
	}
	identity, err := guestbootstrap.ParseKernelArgs(args)
	if err != nil || identity == nil || *identity != spec.Restore.Identity || identity.SnapshotID != ref.SnapshotID || identity.MachineID != m.ID || identity.OperationID != m.OperationID {
		t.Fatal("replacement boot identity mismatch", err)
	}
	if _, err := s.AuthorizePublicationRestore(ctx, cert, cmd.OperationID, cmd.SHA256(), executiongrant.PublicationRestoreBeginScope, backend); !errors.Is(err, ErrConflict) {
		t.Fatal("grant before acknowledgement", err)
	}
	if run != nil {
		run(*cmd)
		if next, err := s.NextCommand(ctx, cert); err != nil || next != nil {
			t.Fatal("command remained pending", err)
		}
		return cmd
	}
	if _, err := s.AckCommand(ctx, cert, cmd.OperationID, cmd.SHA256()); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{executiongrant.PublicationRestoreBeginScope, executiongrant.PublicationRestoreWriteScope, executiongrant.PublicationRestoreSealScope} {
		grant, err := s.AuthorizePublicationRestore(ctx, cert, cmd.OperationID, cmd.SHA256(), scope, backend)
		if err != nil {
			t.Fatal(scope, err)
		}
		if err := executiongrant.VerifyPublicationRestoreFor(signer.PublicKey(), grant, scope, cmd.SHA256(), target, cmd.NodeGeneration, cmd.OperationID, time.Now()); err != nil {
			t.Fatal(scope, err)
		}
		if scope == executiongrant.PublicationRestoreWriteScope && reconstruct != nil {
			reconstruct()
		}
	}
	grant, err := s.AuthorizeStart(ctx, cert, cmd.OperationID, cmd.SHA256())
	if err != nil {
		t.Fatal("start authorization", err)
	}
	if err := executiongrant.VerifyFor(signer.PublicKey(), grant, cmd.SHA256(), target, cmd.NodeGeneration, cmd.OperationID, time.Now()); err != nil {
		t.Fatal("start grant", err)
	}
	return nil
}
