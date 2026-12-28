package serviceinstall

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
)

// A continuity check for an already active forward attempt. The caller must
// independently authenticate the installation, settled history and authority
// and hold the original DATA lock throughout. A match cannot authorize a
// freeze or resume an interrupted attempt.
type freezePrefix struct {
	data         *os.File
	root         upgradeJournalStamp
	journal      *upgradeJournalSnapshot
	binding      upgradeReplayBinding
	closedDigest string
}

func captureFreezePrefix(data *os.File, reviewed string) (*freezePrefix, error) {
	if data == nil || len(reviewed) != 64 || !validHash(reviewed) {
		return nil, ErrRecoveryRequired
	}
	root, err := lockedUpgradeDataStamp(data)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	// The ordinary scan requires proven absence of the pending marker.
	s, err := scanUpgradeJournal(data, nil)
	if err != nil || len(s.attempts) == 0 {
		return nil, ErrRecoveryRequired
	}
	last := len(s.attempts) - 1
	dir := s.attempts[last]
	records := s.records[dir]
	raw := records["plan.json"]
	var plan upgradeJournalPlan
	if dir[5:] != reviewed || len(records) != 4 || hash([]byte(raw)) != reviewed ||
		!canonicalUpgradeRecord(raw, &plan) || plan.Version != 1 {
		return nil, ErrRecoveryRequired
	}
	receipt := s.install["complete.json"]
	for _, prior := range s.attempts[:last] {
		receipt = s.records[prior]["receipt.json"]
		if prior[5:] == reviewed || receipt == "" {
			return nil, ErrRecoveryRequired
		}
	}
	b := plan.Binding
	auth, err := json.Marshal(plan.Authorization)
	if err != nil || hash(auth) != b.AuthorizationSHA256 || hash([]byte(receipt)) != b.FromReceiptSHA256 {
		return nil, ErrRecoveryRequired
	}
	binding := upgradeReplayBinding{FromReceiptSHA256: b.FromReceiptSHA256, PlanSHA256: reviewed, AuthorizationSHA256: b.AuthorizationSHA256}
	prev := reviewed
	for _, name := range []string{"intent", "staged", "admission_closed"} {
		var stage upgradeJournalStage
		raw := records[name+".json"]
		if !canonicalUpgradeRecord(raw, &stage) || stage != (upgradeJournalStage{name, binding, prev}) {
			return nil, ErrRecoveryRequired
		}
		prev = hash([]byte(raw))
	}
	p := &freezePrefix{data: data, root: root, journal: s, binding: binding, closedDigest: prev}
	if p.verify(data) != nil {
		return nil, ErrRecoveryRequired
	}
	return p, nil
}

// Compare the entire inventory, including directory and file stamps. An
// identical replacement must fail even when the stage hashes still match.
func (p *freezePrefix) verify(data *os.File) error {
	if p == nil || data == nil || data != p.data {
		return ErrRecoveryRequired
	}
	if root, err := lockedUpgradeDataStamp(data); err != nil || root != p.root {
		return ErrRecoveryRequired
	}
	current, err := scanUpgradeJournal(data, nil)
	if err != nil || !reflect.DeepEqual(current, p.journal) {
		return ErrRecoveryRequired
	}
	if root, err := lockedUpgradeDataStamp(data); err != nil || root != p.root {
		return ErrRecoveryRequired
	}
	return nil
}

// Compare the already authenticated receipt and consumption pins against
// the local chain before allowing the publisher to create anything.
func (s *upgradeJournalSnapshot) readyForFreeze(e upgradePlanEvidence, b upgradePlanBinding) bool {
	if len(s.attempts) != len(e.Consumed) || len(s.attempts) >= 1024 {
		return false
	}
	head := hash([]byte(s.install["complete.json"]))
	seen := make(map[string]bool)
	for _, dir := range s.attempts {
		records := s.records[dir]
		var receipt upgradeJournalReceipt
		var plan upgradeJournalPlan
		if !canonicalUpgradeRecord(records["receipt.json"], &receipt) || !canonicalUpgradeRecord(records["plan.json"], &plan) {
			return false
		}
		digest := plan.Binding.AuthorizationSHA256
		if seen[digest] || e.Consumed[digest] == "" || e.Consumed[digest] != plan.Authorization.Payload.ID ||
			plan.Binding.FromReceiptSHA256 != head || hash([]byte(records["plan.json"])) != dir[5:] ||
			receipt.Binding != (upgradeReplayBinding{FromReceiptSHA256: head, PlanSHA256: dir[5:], AuthorizationSHA256: digest}) {
			return false
		}
		seen[digest] = true
		head = hash([]byte(records["receipt.json"]))
	}
	return head == b.FromReceiptSHA256
}

// Adding a child changes the journal directory stamp, but must not
// replace that directory or any prior records, even with identical bytes.
func (p *freezePrefix) extends(before *upgradeJournalSnapshot) bool {
	if len(p.journal.attempts) != len(before.attempts)+1 {
		return false
	}
	for path, stamp := range before.stamps {
		got, ok := p.journal.stamps[path]
		if !ok || got.Dev != stamp.Dev || got.Ino != stamp.Ino || path != p.data.Name()+"/service-upgrade" && got != stamp {
			return false
		}
	}
	return true
}

// The running node can update service-agent during staging. Permit a
// changed stamp only for the same directory, keeping the settled pins intact.
func (p *freezePrefix) extendsLive(before *upgradeJournalSnapshot) bool {
	if p == nil || p.data == nil || p.journal == nil || before == nil {
		return false
	}
	path := filepath.Join(p.data.Name(), "service-agent")
	old, pinned := before.stamps[path]
	current, present := p.journal.stamps[path]
	if !pinned || !present || old.Dev != current.Dev || old.Ino != current.Ino {
		return false
	}
	adjusted := *before
	adjusted.stamps = maps.Clone(before.stamps)
	adjusted.stamps[path] = current
	return p.extends(&adjusted)
}
