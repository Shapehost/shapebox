//go:build integration

package machines

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/executiongrant"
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
	checkRecoveredAdmission(t, db, s.signer, cprecovery.ArtifactReference{
		PublicationID: p.ID, ProjectID: p.ProjectID, SnapshotID: snap.ID, Source: p.Source,
		ManifestVersion: 1, ManifestSHA256: strings.Repeat("e", 64), BackendID: backend.ID, BackendConfigSHA256: backend.ConfigSHA256, BackendScope: backend.Scope,
	}, nil)
}

func checkRecoveredAdmission(t *testing.T, db *sql.DB, signer *executiongrant.Signer, ref cprecovery.ArtifactReference, reconstruct func()) {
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
	const target = "node-b"
	addQualifiedNode(t, db, ctx, target, strings.Repeat("b", 32), "bb", string(artifacts))
	if err := s.ConfigureCapacity(ctx, "admin", target, Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); err != nil {
		t.Fatal(err)
	}
	cert := deliveryCert(t, db, ctx, target)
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
	if _, err := s.AuthorizePublicationRestore(ctx, cert, cmd.OperationID, cmd.SHA256(), executiongrant.PublicationRestoreBeginScope, backend); !errors.Is(err, ErrConflict) {
		t.Fatal("grant before acknowledgement", err)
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
}
