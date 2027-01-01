//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Mirror the producer's JSON layout without exposing its internal types.
type l10Start struct {
	Version                int
	Node, SourceInvocation string
	Source                 hostruntime.GenerationObservation
	Head                   machines.UpgradeIssuerHead
	Registration           upgradegrant.RollbackHeartbeatRegistration
}
type l10Finish struct {
	Version                                         int
	BeforeSHA256, ReceiptSHA256, RestoredInvocation string
	Restored                                        hostruntime.GenerationObservation
	PendingMarkerAbsent                             bool
}
type l10Pin struct {
	Version            int
	Node, Plan, Digest string
}
type l10Files struct{ Before, After, Receipt, Operator, Pin []byte }
type l10Expected struct {
	Head                                                       machines.UpgradeIssuerHead
	Node, Plan, Receipt                                        string
	SourceManifest, TargetManifest, SourceHelper, TargetHelper string
	InventoryBefore, InventoryAfter, DuplicateCheck            string
}

func l10Hash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// The files are unmodified Go output. Even a newline changes the commitment.
func l10Exact(raw []byte, limit int, dst any) bool {
	if len(raw) == 0 || len(raw) > limit || json.Unmarshal(raw, dst) != nil {
		return false
	}
	canonical, err := json.Marshal(dst)
	return err == nil && bytes.Equal(raw, canonical)
}

func assembleL10(f l10Files, want l10Expected) ([]byte, error) {
	var a l10Start
	var b l10Finish
	var r upgradegrant.RollbackReceipt
	var op upgradegrant.OperatorConfirmationRecord
	var p l10Pin
	if !l10Exact(f.Before, 64<<10, &a) || !l10Exact(f.After, 64<<10, &b) ||
		!l10Exact(f.Receipt, 16<<10, &r) || !l10Exact(f.Operator, 16<<10, &op) ||
		!l10Exact(f.Pin, 256, &p) || a.Version != 1 || b.Version != 1 || op.Version != 1 || p.Version != 1 ||
		b.BeforeSHA256 != l10Hash(f.Before) || b.ReceiptSHA256 != l10Hash(f.Receipt) ||
		b.ReceiptSHA256 != want.Receipt || !r.Valid() || len(r.Stages) != 9 ||
		!a.Source.RestrictedNetwork || !b.Restored.RestrictedNetwork || !b.PendingMarkerAbsent {
		return nil, errRollbackComparison
	}
	h, reg, e := a.Head, a.Registration, r.Evidence
	if want.InventoryBefore == want.InventoryAfter || want.DuplicateCheck == want.InventoryBefore ||
		want.DuplicateCheck == want.InventoryAfter || h != want.Head || a.Node != want.Node || reg.Node != want.Node || reg.Binding.PlanSHA256 != want.Plan ||
		h.InstallSHA256 != reg.Binding.FromReceiptSHA256 || h.InstallSHA256 == b.ReceiptSHA256 ||
		h.HeadSHA256 != reg.IssuerHeadSHA256 || h.Sequence != 1 || h.CanonicalBytes < 1 || h.CanonicalBytes > 16<<10 ||
		h.KeyID == "" || executiongrant.KeyIDFor(h.PublicKey) != h.KeyID ||
		e.FromManifestSHA256 != want.SourceManifest || e.ToManifestSHA256 != want.TargetManifest ||
		e.FromManifestSHA256 == e.ToManifestSHA256 || a.Source.Generation.HelperSHA256 != want.SourceHelper ||
		len(e.Files) == 0 || e.Files[len(e.Files)-1].SHA256 != want.TargetHelper {
		return nil, errRollbackComparison
	}
	archived, ok := op.Confirmation.OperatorArchive()
	if !ok || !bytes.Equal(archived, f.Operator) || p.Digest != l10Hash(f.Operator) ||
		p.Node != want.Node || p.Plan != want.Plan || !op.Confirmation.Matches(reg, b.RestoredInvocation) {
		return nil, errRollbackComparison
	}
	c := rollbackComparison{
		Version: 1, Receipt: r, ReceiptSHA256: b.ReceiptSHA256,
		Registration: reg, Confirmation: op.Confirmation, Node: a.Node,
		Before: a.Source, After: b.Restored, PriorInvocation: a.SourceInvocation,
		Invocation: b.RestoredInvocation, MarkerAbsent: b.PendingMarkerAbsent,
		InventoryBefore: want.InventoryBefore, InventoryAfter: want.InventoryAfter, DuplicateCheck: want.DuplicateCheck,
	}
	raw, err := json.Marshal(c)
	if err != nil || len(raw) > maxRollbackComparison || reviewUpgradeRollback(bytes.NewReader(raw), io.Discard) != nil {
		return nil, errRollbackComparison
	}
	return raw, nil
}
