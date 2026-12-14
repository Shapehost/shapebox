package checkpointpublication

import (
	"errors"
	"regexp"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

// ExportScope names offline request shapes only. None are registered grants.
type ExportScope string

const (
	ExportBegin   ExportScope = "linux_checkpoint_export_begin"
	ExportRead    ExportScope = "linux_checkpoint_export_read"
	ExportRelease ExportScope = "linux_checkpoint_export_release"
)

var exportNodeID = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}$")
var ErrExportRequest = errors.New("invalid checkpoint export request")

// ExportCommand is stable across retries. The manifest pin commits to the
// source assignment, disk owner and both start and suspend command identities.
type ExportCommand struct {
	Node                                                      Uploader
	OperationID, CheckpointID, LocalManifestSHA256            string
	SuspendResultSHA256, KVMPlatformSHA256, AcknowledgementID string
}

func (c ExportCommand) hold() checkpoint.ExportHold {
	return checkpoint.ExportHold{CheckpointID: c.CheckpointID, ManifestSHA256: c.LocalManifestSHA256,
		OperationID: c.OperationID, CommandSHA256: platformHash("checkpoint-export-command-v1", c)}
}

type ExportRange struct {
	Role           string
	Offset, Length int64
}

func (r ExportRange) valid(a checkpoint.Artifacts, manifestBytes int64) bool {
	var limit int64
	switch r.Role {
	case "root":
		limit = a.Root.Bytes
	case "data":
		limit = a.Data.Bytes
	case "memory":
		limit = a.Memory.Bytes
	case "state":
		limit = a.State.Bytes
	case "local-manifest":
		limit = manifestBytes
	default:
		return false
	}
	return r.Offset >= 0 && r.Length > 0 && r.Length <= snapshotexport.ChunkBytes && r.Offset <= limit-r.Length
}

type ExportRequest struct {
	Scope                  ExportScope
	Command                ExportCommand
	AttemptID              string
	Range                  ExportRange
	TerminalDecisionSHA256 string
}

// ExportBinding models the fields to compare after independent verification.
// It is unsigned and conveys no authority.
type ExportBinding struct {
	Scope                      ExportScope
	Node                       Uploader
	OperationID, RequestSHA256 string
}

func (r ExportRequest) binding() ExportBinding {
	return ExportBinding{r.Scope, r.Command.Node, r.Command.OperationID, platformHash("checkpoint-export-request-v1", r)}
}

// ExportFacts are independent inputs from the helper and the control plane.
// A zero hold with HoldKnown set means confirmed absence.
type ExportFacts struct {
	HoldKnown                                         bool
	Evidence                                          Evidence
	Helper                                            Uploader
	Owner                                             checkpoint.Source
	Hold                                              checkpoint.ExportHold
	OperationID, AttemptID                            string
	ObservedKVMPlatformSHA256, TerminalDecisionSHA256 string
}

// CheckExportRequest compares synthetic inputs only. It does not authenticate
// grants, consume an attempt, open a store or authorize a byte read.
func CheckExportRequest(f ExportFacts, r ExportRequest, b ExportBinding) error {
	e := f.Evidence
	_, raw, err := e.header()
	s := e.Local.Source
	if err != nil || f.Owner != s || !exportNodeID.MatchString(s.NodeID) || f.Helper != (Uploader{s.NodeID, s.NodeGenerationSHA256}) ||
		!acknowledgementID.MatchString(f.OperationID) || f.OperationID == s.StartOperationID || f.OperationID == s.SuspendOperationID || f.OperationID == s.DiskOwnerOperationID ||
		!acknowledgementID.MatchString(f.AttemptID) || r.AttemptID != f.AttemptID {
		return ErrExportRequest
	}
	want := ExportCommand{f.Helper, f.OperationID, e.Local.CheckpointID, e.LocalManifestSHA256, e.SuspendResultSHA256, e.KVMPlatformSHA256, e.AcknowledgementID}
	if r.Command != want || !f.HoldKnown {
		return ErrExportRequest
	}
	present := f.Hold != (checkpoint.ExportHold{})
	if present && f.Hold != want.hold() {
		return ErrExportRequest
	}
	// Terminal decisions close both begin and read. An exact release can
	// confirm absence after an interrupted unlink, even if the KVM class changed.
	switch r.Scope {
	case ExportBegin, ExportRead:
		if uploadMiB(e.Local.Artifacts) > uploadRowMaxMiB || r.TerminalDecisionSHA256 != "" || f.TerminalDecisionSHA256 != "" {
			return ErrExportRequest
		}
		if r.Scope == ExportBegin {
			if r.Range != (ExportRange{}) || f.ObservedKVMPlatformSHA256 != e.KVMPlatformSHA256 {
				return ErrExportRequest
			}
		} else if !present || !r.Range.valid(e.Local.Artifacts, int64(len(raw))) {
			return ErrExportRequest
		}
	case ExportRelease:
		if r.Range != (ExportRange{}) || !publicationDigest.MatchString(f.TerminalDecisionSHA256) || r.TerminalDecisionSHA256 != f.TerminalDecisionSHA256 {
			return ErrExportRequest
		}
	default:
		return ErrExportRequest
	}
	if b != r.binding() {
		return ErrExportRequest
	}
	return nil
}
