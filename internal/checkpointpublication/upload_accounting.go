package checkpointpublication

import (
	"errors"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// Match the snapshot publication reservation limits in migration 0021.
// Staging is disk space, independent of the worker's memory budget.
const (
	uploadStagingMiB  int64 = 40
	uploadRowMaxMiB   int64 = 1 << 20
	uploadQuotaMaxMiB int64 = 1 << 40
)

var ErrUploadCapacity = errors.New("insufficient checkpoint publication capacity")

// UploadUsage includes existing snapshot work and the local checkpoint.
// Staging counts against both disk limits, never against remote quota.
type UploadUsage struct {
	RemoteMiB, ProjectPending, NodePending int64
	ProjectDiskMiB, NodeDiskMiB            int64
}

type UploadBudget struct {
	ProjectID, NodeID           string
	RemoteMiB, PendingLimit     int64
	ProjectDiskMiB, NodeDiskMiB int64
}

// UploadAccount models one operation under the project and source node
// locks. The initial usage excludes this operation. Keep the returned value
// for retries, including after collection. This performs no admission or I/O.
type UploadAccount struct {
	usage                         UploadUsage
	hold                          checkpoint.ExportHold
	remoteMiB                     int64
	outcome                       string
	consumed, released, collected bool
}

func (a UploadAccount) Usage() UploadUsage { return a.usage }

// uploadMiB requires a validated local manifest. Round the combined logical
// size once, including memory and device state.
func uploadMiB(p checkpoint.Artifacts) int64 {
	return 1 + ((p.Root.Bytes + p.Data.Bytes + p.Memory.Bytes + p.State.Bytes - 1) >> 20)
}

func (u UploadUsage) nonnegative() bool {
	return u.RemoteMiB >= 0 && u.ProjectPending >= 0 && u.NodePending >= 0 && u.ProjectDiskMiB >= 0 && u.NodeDiskMiB >= 0
}

func (a UploadAccount) durablePin(pin string) bool {
	return publicationDigest.MatchString(pin) && pin != a.hold.ManifestSHA256
}

// An operation reloaded under the locks must still be backed by each
// outstanding charge. Check before any subtraction, including on retries.
func (a UploadAccount) valid() bool {
	u := a.usage
	if !u.nonnegative() || a.remoteMiB < 1 || a.remoteMiB > uploadRowMaxMiB || (!a.collected && u.RemoteMiB < a.remoteMiB) ||
		!acknowledgementID.MatchString(a.hold.OperationID) || !acknowledgementID.MatchString(a.hold.CheckpointID) ||
		!publicationDigest.MatchString(a.hold.ManifestSHA256) || !publicationDigest.MatchString(a.hold.CommandSHA256) {
		return false
	}
	if !a.released && (u.ProjectPending < 1 || u.NodePending != 1 || u.ProjectDiskMiB < uploadStagingMiB || u.NodeDiskMiB < uploadStagingMiB) {
		return false
	}
	if a.collected && (!a.released || (!a.consumed && a.outcome != "upload_failed")) {
		return false
	}
	if a.outcome == "" {
		return !a.released && !a.consumed
	}
	return a.outcome == "upload_failed" || a.durablePin(a.outcome)
}

// Reserve charges the four logical payload lengths once, without
// sparse discounts. The pinned manifest bounds each length before summing.
func (a UploadAccount) Reserve(b UploadBudget, u UploadUsage, e Evidence, operation string) (UploadAccount, error) {
	_, _, err := e.header()
	s := e.Local.Source
	if err != nil || b.ProjectID != s.ProjectID || b.NodeID != s.NodeID || !exportNodeID.MatchString(s.NodeID) ||
		!acknowledgementID.MatchString(operation) || operation == s.StartOperationID || operation == s.SuspendOperationID || operation == s.DiskOwnerOperationID {
		return a, ErrInvalid
	}
	cmd := ExportCommand{Uploader{s.NodeID, s.NodeGenerationSHA256}, operation, e.Local.CheckpointID, e.LocalManifestSHA256, e.SuspendResultSHA256, e.KVMPlatformSHA256, e.AcknowledgementID}
	// Idempotency precedes capacity checks. A retry at quota, or after
	// release and collection, must never reserve or reopen the upload.
	remote := uploadMiB(e.Local.Artifacts)
	// Aggregate usage can exist even if no operation row was found.
	if a != (UploadAccount{usage: a.usage}) {
		if a.hold != cmd.hold() || a.remoteMiB != remote || !a.valid() {
			return a, ErrInvalid
		}
		return a, nil
	}
	if b.RemoteMiB < 0 || b.RemoteMiB > uploadQuotaMaxMiB || b.PendingLimit < 0 || b.PendingLimit > 64 ||
		b.ProjectDiskMiB < 1 || b.ProjectDiskMiB > uploadQuotaMaxMiB || b.NodeDiskMiB < 1 || b.NodeDiskMiB > uploadQuotaMaxMiB ||
		!u.nonnegative() {
		return a, ErrInvalid
	}
	if remote > uploadRowMaxMiB || remote > b.RemoteMiB-u.RemoteMiB || u.ProjectPending >= b.PendingLimit || u.NodePending != 0 ||
		uploadStagingMiB > b.ProjectDiskMiB-u.ProjectDiskMiB || uploadStagingMiB > b.NodeDiskMiB-u.NodeDiskMiB {
		return a, ErrUploadCapacity
	}
	u.RemoteMiB += remote
	u.ProjectPending++
	u.NodePending++
	u.ProjectDiskMiB += uploadStagingMiB
	u.NodeDiskMiB += uploadStagingMiB
	return UploadAccount{usage: u, hold: cmd.hold(), remoteMiB: remote}, nil
}

// UploadEvent represents independently confirmed facts for one operation.
// Only completion supplies a DCM digest. Collection means the grace period
// elapsed and owned objects other than the permanent marker are proven absent.
type UploadEvent struct {
	Hold                        checkpoint.ExportHold
	Kind, DurableManifestSHA256 string
}

// Apply returns the original account on refusal. An interrupted or ambiguous
// PUT has no terminal event, so both reservations survive rescan and replay.
// Revalidate a loaded operation with Reserve before applying events. Only
// Reserve has the pinned artifact lengths needed to verify the exact charge.
func (a UploadAccount) Apply(e UploadEvent) (UploadAccount, error) {
	if !a.valid() || e.Hold != a.hold || (e.Kind != "completed" && e.DurableManifestSHA256 != "") {
		return a, ErrInvalid
	}
	switch e.Kind {
	case "retry":
		if a.outcome != "" {
			return a, ErrInvalid
		}
	case "completed":
		if !a.durablePin(e.DurableManifestSHA256) || (a.outcome != "" && a.outcome != e.DurableManifestSHA256) {
			return a, ErrInvalid
		}
		a.outcome = e.DurableManifestSHA256
	case "upload_failed":
		if a.outcome != "" && a.outcome != "upload_failed" {
			return a, ErrInvalid
		}
		a.outcome = "upload_failed"
	case "consumed":
		a.consumed = true
		if a.outcome == "" {
			a.outcome = "upload_failed"
		}
	case "hold_released":
		if a.outcome == "" {
			return a, ErrInvalid
		}
		if !a.released {
			a.usage.ProjectPending--
			a.usage.NodePending--
			a.usage.ProjectDiskMiB -= uploadStagingMiB
			a.usage.NodeDiskMiB -= uploadStagingMiB
			a.released = true
		}
	case "collected":
		if !a.released || (!a.consumed && a.outcome != "upload_failed") {
			return a, ErrInvalid
		}
		if !a.collected {
			a.usage.RemoteMiB -= a.remoteMiB
			a.collected = true
		}
	default:
		return a, ErrInvalid
	}
	return a, nil
}
