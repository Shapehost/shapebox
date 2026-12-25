package serviceinstall

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Append a second attempt after a witnessed rollback. Keep the same DATA
// directory under lock across every review, including torn phase records.
func TestUpgradeInterruptedPhaseTransitions(t *testing.T) {
	c := newLockedCatalogFixture(t, "after rollback")
	j := c.j
	attempt := upgradeReplayFixture().Attempts[1]
	records := upgradeRecords(t, c.f, attempt)
	reviewed := hash([]byte(records["plan.json"]))
	proof := string(upgradeJSON(t, upgradeHistoricalProof{c.f.e, c.f.now}))
	dir := filepath.Join(j.data.Name(), "service-upgrade", "0002-"+reviewed)
	journalOK(t, os.Mkdir(dir, 0700))
	write := func(name, raw string) {
		t.Helper()
		file, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		journalOK(t, err)
		_, err = file.WriteString(raw)
		journalOK(t, err)
		journalOK(t, file.Sync())
		journalOK(t, file.Close())
		parent, err := os.Open(dir)
		journalOK(t, err)
		journalOK(t, parent.Sync())
		journalOK(t, parent.Close())
	}
	check := func(stage string, want upgradeDisposition) {
		t.Helper()
		before, err := scanInterruptedJournal(j.data)
		journalOK(t, err)
		got, err := c.w.reviewInterruptedLocked(t.Context(), j.data, c.s, c.prior, c.rows, reviewed, proof)
		if got != want || (want == upgradeRetainUnknown && err != ErrRecoveryRequired) || (want != upgradeRetainUnknown && err != nil) {
			t.Fatalf("%s: got %v, %v, want %v", stage, got, err, want)
		}
		if used, err := c.s.readJournal(t.Context(), j.data); used != nil || err != ErrRecoveryRequired {
			t.Fatalf("%s: unsatisfied attempt reopened ordinary replay", stage)
		}
		after, err := scanInterruptedJournal(j.data)
		journalOK(t, err)
		if !reflect.DeepEqual(before, after) {
			t.Fatalf("%s: diagnostic mutated the journal", stage)
		}
		// The lock and its witness callbacks belong to this parent test.
		// Report each completed check without splitting the journal sequence.
		t.Logf("verified interrupted upgrade: %s", stage)
	}
	write("plan.json", records["plan.json"])
	check("plan only", upgradeRetainUnknown)
	for _, stage := range attempt.Stages {
		name := stage + ".json"
		raw := records[name]
		write(name, raw[:len(raw)/2])
		check("torn "+stage, upgradeRetainUnknown)
		write(name, raw)
		switch stage {
		case "intent":
			check(stage, upgradeInspectStaging)
		case "staged", "admission_closed":
			// Node stop can complete before its admission_closed record.
			check(stage, upgradeInspectAdmission)
		case "helper_quiescent", "helper_stopped", "swap_intent", "swapped", "helper_started", "helper_verified":
			// Helper stop can complete before its helper_stopped record.
			check(stage, upgradeInspectBackups)
		case "admission_reopen_intent":
			check(stage, upgradeRetainReopened)
			pending := fmt.Sprintf(`{"authorization_sha256":%q,"plan_sha256":%q}`, c.f.b.AuthorizationSHA256, reviewed)
			journalOK(t, os.WriteFile(j.pending, []byte(pending), 0400))
			journalOK(t, os.Chown(j.pending, int(UID), int(GID)))
			check("pending", upgradeRetainReopened)
		case "node_started", "node_verified", "completed":
			check(stage, upgradeRetainReopened)
		default:
			t.Fatal("unknown phase", stage)
		}
	}
	// A receipt is for terminal verification. Neither a torn receipt nor
	// an unwitnessed complete one permits a second apply.
	write("receipt.json", "{")
	check("torn receipt", upgradeRetainUnknown)
	write("receipt.json", records["receipt.json"])
	check("unwitnessed receipt", upgradeRetainUnknown)
}

// A signed receipt head cannot authorize rollback beyond the reopen
// boundary. Replay the same attempt prefix on either side of that boundary.
func TestUpgradeRollbackPhaseTransitions(t *testing.T) {
	stages := upgradeReplayFixture().Attempts[1].Stages
	run := func(t *testing.T, prefix []string, retained bool) {
		t.Helper()
		forward := len(prefix)
		if retained {
			// Do not append into the backing array of the forward stages.
			prefix = append(prefix[:forward:forward], "rollback_intent")
		}
		c := newLockedCatalogFixture(t, "initial")
		f, j := c.f, c.j
		records := upgradeRecords(t, f, upgradeReplayAttempt{Stages: prefix, Outcome: "rolled_back"})
		dir := filepath.Join(j.data.Name(), "service-upgrade", "0001-"+hash([]byte(records["plan.json"])))
		journalOK(t, os.MkdirAll(dir, 0700))
		for name, raw := range records {
			journalOK(t, os.WriteFile(filepath.Join(dir, name), []byte(raw), 0600))
		}
		pub, key, err := ed25519.GenerateKey(nil)
		journalOK(t, err)
		snapshot := upgradeSnapshot{1, f.a.NodeID, hash(installIntentBytes(f.e.Installed)), f.b.FromReceiptSHA256, hash([]byte(records["receipt.json"]))}
		reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, snapshot)), Proofs: []string{string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now}))}}
		source := fixtureUpgradeSource(pub, key, f.a.NodeID, &reply)
		source.Initial, source.Releases = c.s.Initial, c.s.Releases
		check := func(wantRollback bool) {
			t.Helper()
			used, err := source.readJournal(t.Context(), j.data)
			if wantRollback {
				if err != nil || len(used) != 1 || used[f.b.AuthorizationSHA256] != f.a.ID {
					t.Fatal("rollback lost grant consumption", err)
				}
			} else if err != ErrRecoveryRequired || used != nil {
				t.Fatal("accepted ambiguous rollback", err)
			}
		}
		if retained {
			// The signed receipt still names the record in both damaged
			// cases. Neither its hash nor the preceding stage replaces it.
			path := filepath.Join(dir, "rollback_intent.json")
			raw := []byte(records["rollback_intent.json"])
			journalOK(t, os.Remove(path))
			check(false)
			journalOK(t, os.WriteFile(path, raw[:len(raw)/2], 0600))
			check(false)
			journalOK(t, os.WriteFile(path, raw, 0600))
			check(forward >= 6 && forward <= 9)
		} else {
			check(forward <= 9)
		}
		// A pending marker in any form prevents treating even an
		// otherwise trustworthy rollback receipt as settled.
		journalOK(t, os.WriteFile(j.pending, nil, 0400))
		journalOK(t, os.Chown(j.pending, int(UID), int(GID)))
		check(false)
	}
	for i, stage := range stages {
		prefix := stages[:i+1]
		t.Run(stage, func(t *testing.T) { run(t, prefix, false) })
		t.Run("retained/"+stage, func(t *testing.T) { run(t, prefix, true) })
	}
}
