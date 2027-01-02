//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && !ins01rollback && ins01fleet

package main

import (
	"encoding/hex"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Use the accepted qualification and registration from this launch.
// A later Ready row on its own cannot identify the first restart.
func (v *ins01FixtureReadings) forwardBound(pin ins01QualificationPin, first ins01QualificationSample, out upgradegrant.Terminal) bool {
	return v.forwardBoundStatus(pin, first, out, "unreported")
}

func (v *ins01FixtureReadings) forwardBoundStatus(pin ins01QualificationPin, first ins01QualificationSample, out upgradegrant.Terminal, want string) bool {
	if v == nil || v.Forward == nil || v.Forward.Report != want || !out.Valid() || !ins01ExpectedPin(out.Receipt) {
		return false
	}
	if want != "unreported" && (want != "reported" || v.Forward.Capability != "terminal" || out.Outcome != "completed") {
		return false
	}
	r, h := pin.reg, pin.head
	if !r.Valid() || r.Pending != out.Pending() || r.SourceGeneration == r.Generation || r.TargetHelper != ins01TargetHelper ||
		r.TargetManifest != ins01TargetManifest || h.Sequence != 1 || !ins01ExpectedPin(h.InstallSHA256) ||
		executiongrant.KeyIDFor(h.PublicKey) != h.KeyID || !first.fresh(pin) || !first.accepted.Valid || !first.valid.Valid ||
		first.accepted.Time.Before(first.heartbeat) || first.accepted.Time.After(first.at) || first.digest == "" {
		return false
	}
	var a, b ins01FixtureSnapshot
	if !ins01FixtureDecode(v.Before, 4096, &a) || !ins01FixtureDecode(v.After, 4096, &b) || !a.valid() || !b.valid() ||
		a.Phase != "before" || b.Phase != "after" || !a.At.Before(r.Intent) || b.At.Before(first.at) ||
		a.Node != r.Node || b.Node != a.Node || a.Generation != r.SourceGeneration || b.Generation != r.Generation ||
		a.Sequence >= r.Sequence || b.Sequence < r.Sequence || a.Epoch >= b.Epoch || b.Epoch != first.epoch ||
		a.Qualification == b.Qualification || b.Qualification != first.digest || !b.Accepted.Equal(first.accepted.Time) ||
		!b.ValidUntil.Equal(first.valid.Time) || a.Certificate != hex.EncodeToString(r.Certificate[:]) ||
		a.Certificate != b.Certificate || !a.Expires.Equal(r.Expires) || !b.Expires.Equal(a.Expires) {
		return false
	}
	if a.Pool != b.Pool || a.Transition != b.Transition || a.VCPUs != b.VCPUs || a.Memory != b.Memory || a.Disk != b.Disk ||
		a.Install != h.InstallSHA256 || a.Install != b.Install || a.IssuerKey != h.KeyID || b.IssuerKey != h.KeyID ||
		a.Head != h.HeadSHA256 || a.Head != b.Head || a.EntryBytes != h.CanonicalBytes || b.EntryBytes != a.EntryBytes ||
		a.Authorization != out.Authorization || b.Authorization != a.Authorization {
		return false
	}
	switch v.Forward.Capability {
	case "terminal", "absent":
		if b.Sequence == r.Sequence {
			return false
		}
	case "pending":
	default:
		return false
	}
	if b.Sequence == r.Sequence && !b.Heartbeat.Equal(first.heartbeat) || b.Sequence > r.Sequence && !b.Heartbeat.After(first.heartbeat) ||
		want == "reported" && !b.Heartbeat.After(first.accepted.Time) {
		return false
	}
	runtime := v.Runtime
	x, y := runtime.Source, runtime.Target
	return runtime.Version == 1 && runtime.PlanSHA256 == out.Plan && runtime.ReceiptSHA256 == out.Receipt &&
		x.GenerationSHA256 == a.Generation && y.GenerationSHA256 == b.Generation &&
		ins01ExpectedPin(x.ExecutableSHA256) && x.ExecutableSHA256 != y.ExecutableSHA256 && y.ExecutableSHA256 == r.TargetHelper &&
		(a.Invocation == "" || a.Invocation == x.NodeInvocation) && (b.Invocation == "" || b.Invocation == y.NodeInvocation)
}
