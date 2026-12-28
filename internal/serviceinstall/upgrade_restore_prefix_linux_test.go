package serviceinstall

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

func TestRestoredPrefix(t *testing.T) {
	for _, name := range []string{"initial", "retry", "repair_key", "repair_row", "receipt_drift", "late_pending", "missing_issuance", "omitted_consumption", "adjacent", "unlinked", "wrong_source", "wrong_review", "lost_guard", "cancel"} {
		t.Run(name, func(t *testing.T) {
			fixture := "after rollback"
			n, seq := 8, 2
			switch name {
			case "initial":
				fixture = "initial"
				n, seq = 6, 1
			case "receipt_drift":
				fixture = "rollback receipt drift"
			case "late_pending":
				fixture = "late pending"
			case "missing_issuance":
				fixture = "missing issuance"
			case "omitted_consumption":
				fixture = "omitted consumption"
			case "adjacent":
				n = 7
			}
			c := newLockedCatalogFixture(t, fixture)
			_, tail := interruptedUpgradeFixture(t, c.f, n)
			addRollbackIntent(t, tail, upgradeRollbackPredecessor(n))
			if name == "unlinked" {
				tail.Records["rollback_intent.json"] = tail.Records["intent.json"]
			}
			root := c.j.data.Name()
			dir := filepath.Join(root, "service-upgrade", fmt.Sprintf("%04d-%s", seq, tail.Reviewed))
			journalOK(t, os.MkdirAll(dir, 0700))
			for file, raw := range tail.Records {
				journalOK(t, exclusive(filepath.Join(dir, file), []byte(raw), 0600))
			}
			data, err := os.Open(root)
			journalOK(t, err)
			defer data.Close()
			files := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
			agent, err := files.open(data, "service-agent", true)
			journalOK(t, err)
			defer agent.Close()
			state := restoredObserverState{data, agent}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			source := modernNodeSource{c.f.initial.ManifestSHA256, tail.Proof.Installed.Agent.SHA256}
			c.s.modernSources = map[string]string{source.manifest: source.agent}
			if name == "wrong_source" {
				c.s.modernSources[source.manifest] = hash(nil)
			}
			if name == "wrong_review" {
				tail.Reviewed = hash(nil)
			}
			w, rows := c.w, slices.Clone(c.rows)
			w.Key = slices.Clone(c.w.Key)
			if name == "repair_key" {
				w.Key[0] ^= 1
			}
			if name == "repair_row" {
				rows[0] = "{}"
			}
			guard := func(context.Context) error {
				copy(w.Key, c.w.Key)
				copy(rows, c.rows)
				if *c.reads > 0 {
					if name == "lost_guard" {
						return ErrRecoveryRequired
					}
					if name == "cancel" {
						cancel()
					}
				}
				return nil
			}
			got, err := state.reviewPrefix(ctx, w, c.s, c.prior, rows, tail.Reviewed, string(upgradeJSON(t, tail.Proof)), guard)
			if name == "initial" || name == "retry" {
				journalOK(t, err)
				if got.source != source || got.pins.manifestSHA256 != source.manifest || got.head != (upgradeIssuerHead{len(c.rows), hash([]byte(c.rows[len(c.rows)-1]))}) || !reflect.DeepEqual(got.records, tail.Records) {
					t.Fatal("wrong authenticated prefix")
				}
			} else if err == nil || !reflect.DeepEqual(got, restoredPrefix{}) {
				t.Fatal("accepted uncertain prefix")
			}
			if (name == "receipt_drift" || name == "late_pending") && *c.reads < 4 {
				t.Fatal("missed witness mutation")
			}
		})
	}
}
