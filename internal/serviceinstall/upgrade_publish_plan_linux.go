package serviceinstall

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"

	"golang.org/x/sys/unix"
)

// Publish only the previously authenticated plan, under DATA. Any failure
// after creation leaves the entire attempt in place for recovery.
func publishUpgradePlan(ctx context.Context, data *os.File, before *upgradeJournalSnapshot, reviewed string, afterRoot func(bool) bool, check func(context.Context) error, syncFile func(*os.File) error) (*upgradeJournalSnapshot, error) {
	var plan upgradeJournalPlan
	if data == nil || before == nil || check == nil || afterRoot == nil || syncFile == nil || upgradeReviewExpired(ctx) || len(before.attempts) >= 1024 || int64(len(reviewed)) > before.remaining || !canonicalUpgradeRecord(reviewed, &plan) || plan.Version != 1 {
		return nil, ErrRecoveryRequired
	}
	digest := hash([]byte(reviewed))
	b := plan.Binding
	binding := upgradeReplayBinding{FromReceiptSHA256: b.FromReceiptSHA256, PlanSHA256: digest, AuthorizationSHA256: b.AuthorizationSHA256}
	intent := upgradeJournalStage{"intent", binding, digest}
	raw, err := json.Marshal(intent)
	if err != nil || !roomForStart(before.remaining-int64(len(reviewed)), raw, intent, 0) {
		return nil, ErrRecoveryRequired
	}
	head := before.install["complete.json"]
	for _, name := range before.attempts {
		if len(name) != 69 || name[5:] == digest || before.records[name]["receipt.json"] == "" {
			return nil, ErrRecoveryRequired
		}
		head = before.records[name]["receipt.json"]
	}
	if head == "" || hash([]byte(head)) != b.FromReceiptSHA256 {
		return nil, ErrRecoveryRequired
	}
	root, err := lockedUpgradeDataStamp(data)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	expected := *before
	expected.stamps = maps.Clone(before.stamps)
	expected.records = maps.Clone(before.records)
	// Allow heartbeat metadata only. Never accept another agent directory.
	verify := func() bool {
		if upgradeReviewExpired(ctx) || check(ctx) != nil {
			return false
		}
		current, e := scanUpgradeJournal(data, nil)
		if e != nil {
			return false
		}
		path := data.Name() + "/service-agent"
		old, ok := expected.stamps[path]
		got := current.stamps[path]
		if !ok || old.Dev != got.Dev || old.Ino != got.Ino {
			return false
		}
		current.stamps[path] = old
		held, e := lockedUpgradeDataStamp(data)
		return e == nil && held == root && reflect.DeepEqual(current, &expected) && !upgradeReviewExpired(ctx)
	}
	if !verify() {
		return nil, ErrRecoveryRequired
	}
	const journalName = "service-upgrade"
	path := data.Name() + "/" + journalName
	old, exists := expected.stamps[path]
	if !exists && unix.Mkdirat(int(data.Fd()), journalName, 0700) != nil {
		return nil, ErrRecoveryRequired
	}
	journal, err := expected.open(data, journalName, true)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer journal.Close()
	if exists && expected.stamps[path] != old {
		return nil, ErrRecoveryRequired
	}
	fresh, err := lockedUpgradeDataStamp(data)
	if err != nil || fresh.Dev != root.Dev || fresh.Ino != root.Ino || exists && fresh != root {
		return nil, ErrRecoveryRequired
	}
	root = fresh
	if !exists {
		expected.attempts = []string{}
	}
	if !afterRoot(!exists) || !verify() {
		return nil, ErrRecoveryRequired
	}
	name := fmt.Sprintf("%04d-%s", len(before.attempts)+1, digest)
	if unix.Mkdirat(int(journal.Fd()), name, 0700) != nil {
		return nil, ErrRecoveryRequired
	}
	attempt, err := expected.open(journal, name, true)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	defer attempt.Close()
	var st unix.Stat_t
	if unix.Fstat(int(journal.Fd()), &st) != nil {
		return nil, ErrRecoveryRequired
	}
	expected.stamps[path] = interruptedStamp(st)
	expected.attempts = append(slices.Clone(before.attempts), name)
	expected.records[name] = map[string]string{}
	if !verify() {
		return nil, ErrRecoveryRequired
	}
	var held *os.File
	err = appendStartFile(attempt, &expected, name, "plan.json", []byte(reviewed), &held, syncFile)
	if held == nil {
		return nil, ErrRecoveryRequired
	}
	if held.Close() != nil || err != nil || !verify() || syncFile(journal) != nil || !verify() || syncFile(data) != nil || !verify() {
		return nil, ErrRecoveryRequired
	}
	delete(expected.stamps, data.Name()+"/service-agent")
	delete(expected.stamps, data.Name()+"/"+terminalStageName)
	return &expected, nil
}
