//go:build linux || darwin

package serviceinstall

import (
	"bytes"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

// Offline projection only. Never pass this projection to Apply or overwrite
// complete.json. A coordinator would need separate authenticated, durable
// transition evidence and live checks under the installation lock.
type ticketRetirement struct {
	unit          string
	before        completion
	issuer        enrollment.TicketReceipt
	invocation    string
	releaseReview string
}

// reviewRetirement requires the original independently pinned completion,
// the approved source configuration and the issuer's reconciled observation
// for the intended host's signed CSR. The channel's expiration is truncated
// to whole seconds. A consumed attempt can be reviewed after ticket expiry.
func (a pendingRegistration) reviewRetirement(p Plan, config, preflight, raw []byte, pin, invocation string, issuer enrollment.TicketReceipt) (ticketRetirement, error) {
	var zero ticketRetirement
	var nc nodeclient.Config
	if ValidatePlan(p) != nil || p.Digest != a.plan || !validHash(a.review) || !upgradeID.MatchString(a.node) || !upgradeID.MatchString(a.id) ||
		!upgradeID.MatchString(invocation) || len(preflight) > maxJSON || len(config) > maxJSON || hash(config) != p.NodeConfig.SHA256 ||
		decode(config, &nc) != nil || nc.Validate() != nil || nc.ExpectedNodeID != a.node || nc.TicketFile != "/etc/shapebox-input/ticket" ||
		nc.ServerCAFile != p.ServerCA.Path || nc.NodeCAFile != p.NodeCA.Path ||
		nc.AutoQualification != p.AutomaticQualification || validatePublicationNode(p, nc) != nil ||
		len(raw) > maxJSON || hash(raw) != pin {
		return zero, ErrRecoveryRequired
	}
	// Check the installer's runtime requirements without reopening the
	// original smoke profile. Preview needs a runtime and both reconcilers.
	// Its profile contents were checked at the authenticated handoff.
	if nc.PreviewRelay && (p.Config.Runtime == nil || !nc.LifecycleReconciliation || !nc.RuntimeReconciliation) {
		return zero, ErrRecoveryRequired
	}
	settings := nc
	settings.PreviewRelay = false
	if validateRuntimeNode(p, settings) != nil {
		return zero, ErrRecoveryRequired
	}
	ttl := a.expires - a.issued
	if a.issued <= 0 || a.expires <= a.issued || ttl < 60 || ttl > 3600 || issuer.Status != "consumed" || issuer.NodeRevoked || !issuer.CSRMatched ||
		issuer.TicketID != a.id || issuer.ReservedNodeID != a.node || !validHash(issuer.CertificateSHA256) ||
		issuer.ExpiresAt.Unix() != a.expires || issuer.ConsumedAt.Before(issuer.ExpiresAt.Add(-time.Duration(ttl)*time.Second)) ||
		!issuer.ConsumedAt.Before(issuer.ExpiresAt) || issuer.ConsumedAt.After(time.Now()) ||
		!issuer.CancelledAt.IsZero() || issuer.CancellationReason != "" {
		return zero, ErrRecoveryRequired
	}
	done, err := DecodeInstallCompletion(p, raw)
	if err != nil || !reflect.DeepEqual(done.ResumeRetirementPolicy, p.Config.ResumeRetirementPolicy) {
		return zero, ErrRecoveryRequired
	}
	canonical, err := json.Marshal(done)
	if err != nil || !bytes.Equal(canonical, raw) || done.State.SHA256 != "" || done.MountTarget.SHA256 != "" {
		return zero, ErrRecoveryRequired
	}
	if !ticketRecordsCoherent("", done.Files, done.State, done.MountTarget) {
		return zero, ErrRecoveryRequired
	}
	for _, f := range done.Files {
		if _, expected := expectedFile(p, f.Path); expected != "" && f.SHA256 != expected {
			return zero, ErrRecoveryRequired
		}
		switch f.Path {
		case configRoot + "/preflight.json":
			installed, err := DeriveTeardownFile(p, f.Path, preflight)
			if err != nil || f.SHA256 != hash(installed) {
				return zero, ErrRecoveryRequired
			}
		case configRoot + "/node.json":
			if f.SHA256 != hash(installedNodeConfig(p, nc)) {
				return zero, ErrRecoveryRequired
			}
		case configRoot + "/ticket", unitPath(nodeUnitName):
			if f.GID != 0 {
				return zero, ErrRecoveryRequired
			}
		}
	}
	// Keep --ensure-enrolled so the existing key, certificate, trust set and
	// expected node are checked before the first heartbeat. No fallback
	// credential is supplied when the installed identity is missing.
	const load = "LoadCredential=ticket:" + configRoot + "/ticket\n"
	if strings.Count(p.NodeUnit, "\n"+load) != 1 {
		return zero, ErrRecoveryRequired
	}
	unit := strings.Replace(p.NodeUnit, load, "", 1)
	return ticketRetirement{unit, done, issuer, invocation, a.review}, nil
}

// These must be positive observations. Failure to inspect any credential
// location does not establish absence. The identity and sequence come from
// an authenticated heartbeat of the new invocation, not service health.
type ticketRestart struct {
	boot, invocation, node, fingerprint                  string
	sequence                                             int64
	inputAbsent, credentialAbsent, installedSourceAbsent bool
	state, mount                                         record
	files                                                []record
}

// A successful restart without the unit credential must precede removal
// of the installed source. Its original inode is still required here.
type ticketlessInstallation struct {
	review                       ticketRetirement
	replacement                  record
	last                         ticketRestart
	priorBoots, priorInvocations map[string]bool
}

func (r ticketRetirement) issuerMatches(fresh enrollment.TicketReceipt) bool {
	old := r.issuer
	if !fresh.ExpiresAt.Equal(old.ExpiresAt) || !fresh.ConsumedAt.Equal(old.ConsumedAt) {
		return false
	}
	fresh.ExpiresAt, fresh.ConsumedAt = old.ExpiresAt, old.ConsumedAt
	return fresh == old
}

func (r ticketRetirement) confirmRestart(s ticketRestart, priorSequence int64, fresh enrollment.TicketReceipt) (ticketlessInstallation, error) {
	if !r.issuerMatches(fresh) || priorSequence < 0 || s.sequence <= priorSequence || s.invocation == r.invocation || s.installedSourceAbsent {
		return ticketlessInstallation{}, ErrRecoveryRequired
	}
	candidate := ticketlessInstallation{review: r}
	for _, f := range s.files {
		if f.Path == unitPath(nodeUnitName) {
			candidate.replacement = f
		}
	}
	for _, f := range append(slices.Clone(r.before.Files), r.before.State, r.before.MountTarget) {
		// The first ticketless restart may already be on a new boot.
		// Seed remember with the coherent installation boot, if stamped.
		if f.BootID != "" {
			candidate.last.boot = f.BootID
		}
		if candidate.replacement.Device == f.Device && candidate.replacement.Inode == f.Inode {
			return ticketlessInstallation{}, ErrRecoveryRequired
		}
	}
	if !candidate.matches(s, false) {
		return ticketlessInstallation{}, ErrRecoveryRequired
	}
	candidate.remember(s)
	return candidate, nil
}

// Keep a private comparison point across accepted observations. A failed
// check must never advance it. This is in-memory only, with one reviewer.
func (t *ticketlessInstallation) remember(s ticketRestart) {
	// Retire identities only after all checks pass. Copy on change so a
	// separate value copy cannot alter an earlier review.
	retire := func(seen map[string]bool, last, next string) map[string]bool {
		if last == "" || last == next {
			return seen
		}
		if seen == nil {
			return map[string]bool{last: true}
		}
		seen = maps.Clone(seen)
		seen[last] = true
		return seen
	}
	t.priorBoots = retire(t.priorBoots, t.last.boot, s.boot)
	t.priorInvocations = retire(t.priorInvocations, t.last.invocation, s.invocation)
	s.files = slices.Clone(s.files)
	t.last = s
}

func (t *ticketlessInstallation) verifyAfterRemoval(s ticketRestart, fresh enrollment.TicketReceipt) error {
	last := t.last
	if !t.review.issuerMatches(fresh) || s.sequence < last.sequence ||
		t.priorBoots[s.boot] || t.priorInvocations[s.invocation] ||
		(s.invocation != last.invocation && s.sequence == last.sequence) ||
		(s.boot != last.boot && s.invocation == last.invocation) ||
		!s.installedSourceAbsent || !t.matches(s, true) ||
		!ticketRecordMatches(last.state, s.state) || !ticketRecordMatches(last.mount, s.mount) {
		return ErrRecoveryRequired
	}
	previous := make(map[string]record, len(last.files))
	for _, f := range last.files {
		previous[f.Path] = f
	}
	for _, f := range s.files {
		if !ticketRecordMatches(previous[f.Path], f) {
			return ErrRecoveryRequired
		}
	}
	t.remember(s)
	return nil
}

// An installation or restart is one observation. All available filesystem
// stamps must agree on its boot and each device has one filesystem identity.
func ticketRecordsCoherent(boot string, files []record, state, mount record) bool {
	seen := make(map[[2]uint64]bool)
	devices := make(map[uint64]string)
	for _, f := range append(slices.Clone(files), state, mount) {
		id := [2]uint64{f.Device, f.Inode}
		if f.Inode == 0 || !f.Stamp.Valid() || seen[id] {
			return false
		}
		seen[id] = true
		if boot == "" {
			boot = f.BootID
		}
		if f.BootID != "" && f.BootID != boot {
			return false
		}
		if uuid, ok := devices[f.Device]; ok && uuid != f.FilesystemUUID {
			return false
		}
		devices[f.Device] = f.FilesystemUUID
	}
	return true
}

// Preserve the reboot rules of verifyRecord. Device renumbering needs a
// known different boot on the same filesystem and the same inode.
func ticketRecordMatches(want, got record) bool {
	if !got.Stamp.Valid() || !want.Stamp.Matches(want.Device, got.Device, got.Stamp) {
		return false
	}
	got.Device, got.Stamp = want.Device, want.Stamp
	return got == want
}

func (t ticketlessInstallation) matches(s ticketRestart, removed bool) bool {
	r := t.review
	if r.unit == "" || !fsidentity.ValidUUID(s.boot) || !upgradeID.MatchString(s.invocation) || s.invocation == r.invocation || s.sequence <= 0 ||
		!s.inputAbsent || !s.credentialAbsent || s.node != r.issuer.ReservedNodeID || s.fingerprint != r.issuer.CertificateSHA256 ||
		!ticketRecordMatches(r.before.State, s.state) || !ticketRecordMatches(r.before.MountTarget, s.mount) {
		return false
	}
	expected := make(map[string]record, len(r.before.Files))
	for _, f := range r.before.Files {
		if removed && f.Path == configRoot+"/ticket" {
			continue
		}
		if f.Path == unitPath(nodeUnitName) {
			replacement := t.replacement
			if replacement.Path != f.Path || replacement.SHA256 != hash([]byte(r.unit)) || replacement.Mode != 0644 ||
				replacement.UID != 0 || replacement.GID != 0 || replacement.Inode == 0 || replacement.Inode == f.Inode ||
				replacement.Device != f.Device || replacement.Stamp != f.Stamp {
				return false
			}
			f = replacement
		}
		expected[f.Path] = f
	}
	if len(s.files) != len(expected) {
		return false
	}
	if !ticketRecordsCoherent(s.boot, s.files, s.state, s.mount) {
		return false
	}
	for _, f := range s.files {
		want, ok := expected[f.Path]
		if !ok || !ticketRecordMatches(want, f) {
			return false
		}
		delete(expected, f.Path)
	}
	return true
}
