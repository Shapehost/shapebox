package serviceinstall

import (
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Compare the entire value against the independent owner's scope. Matching
// does not establish service exclusion or the source's rollback capability.
type upgradeLaunchScope struct {
	reviewed, boot, installation, node, generation string
	dataDir, observation                           string
	data                                           installer.DataIdentity
	units                                          [3]string
	forward, until                                 time.Time
	intent                                         writerIntentPermit // Nonzero only for a separately approved reservation.
}

func installedLaunchScope(reviewed, plan, observation string, forward time.Time) (upgradeLaunchScope, error) {
	return deriveInstalledScope(reviewed, plan, observation, forward, writerIntentPermit{})
}

// A distinct, signed reservation can cover at most the initial intent.
// Every ordinary launch still requires automatic rollback eligibility.
func deriveInstalledScope(reviewed, plan, observation string, forward time.Time, intent writerIntentPermit) (upgradeLaunchScope, error) {
	var zero upgradeLaunchScope
	o := stageObserver{reviewed: reviewed}
	e := &o.evidence
	if len(reviewed) != 64 || len(observation) > 128<<10 || decode([]byte(observation), e) != nil {
		return zero, ErrRecoveryRequired
	}
	raw, err := json.Marshal(e)
	// The installed pair has no boot interlock. A systemd-enabled service
	// could start the candidate on the next boot before recovery runs.
	if err != nil || string(raw) != observation || e.Installed.Config.Installer.EnableService ||
		!o.acceptsProposal(plan, e.NodeID, time.Now()) {
		return zero, ErrRecoveryRequired
	}
	if intent == (writerIntentPermit{}) {
		// A candidate may have started before its durable stage was recorded.
		disposition, err := rollbackDisposition(upgradeHistoricalProof{upgradePlanEvidence: *e}, 7)
		if err != nil || disposition != upgradeInspectBackups {
			return zero, ErrRecoveryRequired
		}
	} else if floors, err := satisfiesRollbackFloors(*e, 7); err != nil || !floors ||
		!intent.covers(reviewed, hash(raw), forward, intent.approval.trust) ||
		e.Compat == nil || !e.Compat.Record.HelperStartWritesState {
		return zero, ErrRecoveryRequired
	}
	data := e.Host.DataIdentity()
	if !fsidentity.ValidUUID(data.BootID) ||
		!fsidentity.ValidUUID(data.FilesystemUUID) || data.DataDevice == 0 || data.DataDevice != e.Installed.Snapshot.DataDevice ||
		e.Host.DataDir != e.Installed.Config.Installer.DataDir {
		return zero, ErrRecoveryRequired
	}
	forward = forward.UTC()
	until := forward.Add(upgradeCleanupGrace)
	if !time.Now().Before(forward) || !forward.Before(until) || until.Year() > 9999 {
		return zero, ErrRecoveryRequired
	}
	s := upgradeLaunchScope{
		reviewed: reviewed, boot: data.BootID, installation: e.Installed.Digest, node: e.NodeID,
		generation: e.Generation.SHA256(), dataDir: e.Host.DataDir, data: data,
		observation: hash(raw), forward: forward, until: until, intent: intent,
	}
	units := installationUnits(e.Installed)
	if copy(s.units[:], units) != len(units) {
		return zero, ErrRecoveryRequired
	}
	return s, nil
}

// A public comparison value. No ticket field grants authority or selects a path.
func (s upgradeLaunchScope) ticket() []byte {
	return []byte("shapebox/installed-upgrade/v1\n" + s.reviewed + "\n" + s.boot + "\n" + s.observation + "\n" + s.forward.UTC().Format(time.RFC3339Nano) + "\n")
}

// Both processes derive the same fixed-size comparison from independent
// inputs. A match conveys no credentials or authority. Keep the later
// comparison against the live process and fleet observation as well.
func (s upgradeLaunchScope) admissionTicket(trust string) []byte {
	if !validHash(trust) || !validHash(s.reviewed) || !validHash(s.observation) || !fsidentity.ValidUUID(s.boot) {
		return nil
	}
	if s.intent != (writerIntentPermit{}) {
		if !s.intent.covers(s.reviewed, s.observation, s.forward, trust) {
			return nil
		}
		const domain = "shapebox/installed-intent-admission/v1"
		digest := hash(append([]byte(domain+"\x00"+trust+hash(s.intent.signature[:])), s.ticket()...))
		return []byte(domain + "\n" + digest + "\n")
	}
	const domain = "shapebox/installed-admission/v1"
	digest := hash(append([]byte(domain+"\x00"+trust), s.ticket()...))
	return []byte(domain + "\n" + digest + "\n")
}

func (s upgradeLaunchScope) confirms(plan string, terminal upgradegrant.Terminal) bool {
	var p upgradeJournalPlan
	return s.intent == (writerIntentPermit{}) && terminal.Valid() && terminal.Plan == s.reviewed && canonicalUpgradeRecord(plan, &p) && p.Version == 1 &&
		hash([]byte(plan)) == s.reviewed && terminal.Authorization == p.Binding.AuthorizationSHA256
}

func (s upgradeLaunchScope) response(plan, raw string) (upgradegrant.Terminal, error) {
	terminal, ok := upgradegrant.ParseTerminal([]byte(raw))
	if ok && s.confirms(plan, terminal) {
		encoded, err := json.Marshal(terminal)
		if err == nil && string(encoded) == raw {
			return terminal, nil
		}
	}
	return upgradegrant.Terminal{}, ErrRecoveryRequired
}
