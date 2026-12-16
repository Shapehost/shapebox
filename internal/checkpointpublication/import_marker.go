package checkpointpublication

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// checkImportedClaimMarker compares a synthetic claim or running record with
// the receipt retained independently for that attempt. Never issue another
// marker PUT on recovery, even when the version list is empty. The caller
// supplies the trusted retention horizon and the original command pins.
// This offline comparison neither establishes freshness nor permits launch.
func checkImportedClaimMarker(ctx context.Context, store markerReader, until time.Time, pin MarkerReceipt, e Evidence, b ImportBinding, dcm, local, record []byte, obs ImportObservation, owner checkpoint.Ownership) error {
	if ctx == nil || store == nil {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if owner.Phase != "resume_claimed" && owner.Phase != "resume_running" {
		return ErrImportIdentity
	}
	if err := CheckImportedIdentity(e, b, dcm, local, record, obs, owner); err != nil {
		return err
	}
	if pin.VersionID == "" || !publicationDigest.MatchString(pin.SHA256) {
		return ErrMarkerUnavailable
	}
	if until.Location() != time.UTC || until.Nanosecond() != 0 || !until.After(time.Now()) {
		return ErrBucketUnprotected
	}
	if err := checkMarkerProtection(ctx, store, until); err != nil {
		return err
	}
	want := ConsumptionMarker{
		CheckpointID: b.CheckpointID, DurableManifestSHA256: b.DurableManifestSHA256,
		Consumer: MarkerConsumer{MachineID: b.SuccessorID, NodeID: b.NodeID, Kind: "cross_host", TransferAttemptID: b.AttemptID},
	}
	got, err := readOldestMarker(ctx, store, markerKey(b.ProjectID, b.CheckpointID), want, until)
	if err != nil {
		return err
	}
	if got != pin {
		return ErrMarkerUnavailable
	}
	return nil
}
