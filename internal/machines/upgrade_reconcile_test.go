package machines

import (
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestUpgradeReconcileJournal(t *testing.T) {
	node := strings.Repeat("a", 32)
	key := base64.RawURLEncoding.EncodeToString([]byte(node))
	h := func(s string) string { return upgradeHistoryHash([]byte(s)) }
	pin := upgradeAppendHead{InstallSHA256: h("install"), KeyID: executiongrant.KeyIDFor(key), PublicKey: key, HeadSHA256: h("issuer"), Sequence: 3, CanonicalBytes: 1024}
	j := upgradeRestoreJournal{node, pin.InstallSHA256, h("two"), true, []upgradeRestoreAttempt{
		{strings.Repeat("b", 32), h("grant1"), pin.InstallSHA256, h("one")},
		{strings.Repeat("c", 32), h("grant2"), h("one"), h("two")},
	}}
	used, err := j.consumed(node, pin)
	if err != nil || len(used) != 2 || used[h("grant2")] != j.Attempts[1] {
		t.Fatal("valid journal", err)
	}
	for name, change := range map[string]func(*upgradeRestoreJournal){
		"node": func(j *upgradeRestoreJournal) { j.NodeID = strings.Repeat("b", 32) },
		"installation": func(j *upgradeRestoreJournal) {
			j.InstallSHA256 = h("replacement")
			j.Attempts[0].ParentSHA256 = j.InstallSHA256
		},
		"pending":     func(j *upgradeRestoreJournal) { j.PendingResolved = false },
		"absent scan": func(j *upgradeRestoreJournal) { j.Attempts = nil; j.HeadSHA256 = j.InstallSHA256 },
		"head":        func(j *upgradeRestoreJournal) { j.HeadSHA256 = h("one") },
		"fork":        func(j *upgradeRestoreJournal) { j.Attempts[1].ParentSHA256 = j.InstallSHA256 },
		"cycle": func(j *upgradeRestoreJournal) {
			j.Attempts[1].ReceiptSHA256 = j.InstallSHA256
			j.HeadSHA256 = j.InstallSHA256
		},
		"duplicate grant":    func(j *upgradeRestoreJournal) { j.Attempts[1].GrantID = j.Attempts[0].GrantID },
		"duplicate envelope": func(j *upgradeRestoreJournal) { j.Attempts[1].EnvelopeSHA256 = j.Attempts[0].EnvelopeSHA256 },
		"missing receipt":    func(j *upgradeRestoreJournal) { j.Attempts[1].ReceiptSHA256 = ""; j.HeadSHA256 = "" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := j
			bad.Attempts = slices.Clone(j.Attempts)
			change(&bad)
			if got, err := bad.consumed(node, pin); got != nil || !errors.Is(err, ErrConflict) {
				t.Fatal("unsafe projection", got, err)
			}
		})
	}
}
