package serviceinstall

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestUpgradeIssuerHistory(t *testing.T) {
	f := newUpgradeFixture(t)
	i, r := newUpgradeIssuer(t, f)
	node, install := r.node, f.e.HeadReceiptSHA256
	root := initialUpgradeIssuerHead(node, install)
	first := i.issue(t, f, "one", r)
	f.now = f.now.Add(time.Hour)
	second := i.issue(t, f, "two", r)
	if string(i.issue(t, f, "one", r)) != string(first) {
		t.Fatal("expired retry changed")
	}
	admin := strings.Repeat("c", 32)
	row1 := upgradeIssuerEntry{1, root.SHA256, admin, hash([]byte("one")), first}
	encode := func(row upgradeIssuerEntry) string { return string(upgradeJSON(t, row)) }
	raw1 := encode(row1)
	prefix := upgradeIssuerHead{1, hash([]byte(raw1))}
	row2 := upgradeIssuerEntry{2, prefix.SHA256, admin, hash([]byte("two")), second}
	raw2 := encode(row2)
	rows := []string{raw1, raw2}
	current := upgradeIssuerHead{2, hash([]byte(raw2))}
	var signed upgradeAuthorization
	if err := json.Unmarshal(second, &signed); err != nil {
		t.Fatal(err)
	}
	used := upgradeConsumption{hash(second): signed.Payload.ID}
	check := func(t *testing.T, prior, latest upgradeIssuerHead, records []string, journal upgradeConsumption, ok bool) {
		t.Helper()
		err := verifyUpgradeIssuerHistory(node, install, f.e.RuntimeTrust, prior, latest, records, journal)
		if (ok && err != nil) || (!ok && !errors.Is(err, ErrRecoveryRequired)) {
			t.Fatalf("expected pass %v, got %v", ok, err)
		}
	}
	check(t, root, root, []string{}, upgradeConsumption{}, true)
	check(t, root, current, rows, used, true)
	check(t, prefix, current, rows, used, true)
	check(t, current, current, rows, used, true)
	check(t, root, root, nil, upgradeConsumption{}, false)
	check(t, prefix, current, rows, nil, false)
	check(t, current, prefix, rows[:1], upgradeConsumption{}, false)
	check(t, root, current, rows[:1], upgradeConsumption{}, false)
	check(t, root, current, []string{raw2, raw1}, used, false)
	check(t, prefix, current, rows, upgradeConsumption{hash(nil): signed.Payload.ID}, false)
	check(t, prefix, current, rows, upgradeConsumption{hash(second): strings.Repeat("d", 32)}, false)
	check(t, initialUpgradeIssuerHead(node, hash(nil)), current, rows, used, false)
	check(t, upgradeIssuerHead{2, hash(nil)}, current, rows, used, false)
	// A CP with no predecessor can issue grants for its own release.
	noPrevious := *f
	noPrevious.a = signed.Payload
	noPrevious.a.PreviousRelease = ""
	standalone := row2
	standalone.Authorization = noPrevious.sign(t)
	raw := encode(standalone)
	check(t, prefix, upgradeIssuerHead{2, hash([]byte(raw))}, []string{raw1, raw}, upgradeConsumption{}, true)

	// A rewritten prefix must fail even with a fully recomputed current pin.
	replaced := row1
	replaced.AdminID = strings.Repeat("d", 32)
	new1 := encode(replaced)
	linked := row2
	linked.Parent = hash([]byte(new1))
	new2 := encode(linked)
	check(t, prefix, upgradeIssuerHead{2, hash([]byte(new2))}, []string{new1, new2}, used, false)

	for name, change := range map[string]func(*upgradeIssuerEntry){
		"wrong parent":        func(e *upgradeIssuerEntry) { e.Parent = root.SHA256 },
		"gap":                 func(e *upgradeIssuerEntry) { e.Sequence++ },
		"invalid actor":       func(e *upgradeIssuerEntry) { e.AdminID = "" },
		"duplicate request":   func(e *upgradeIssuerEntry) { e.RequestKeySHA256 = row1.RequestKeySHA256 },
		"empty key":           func(e *upgradeIssuerEntry) { e.RequestKeySHA256 = "" },
		"digest of empty key": func(e *upgradeIssuerEntry) { e.RequestKeySHA256 = hash(nil) },
		"invalid current without predecessor": func(e *upgradeIssuerEntry) {
			copy := *f
			copy.a = signed.Payload
			copy.a.CPRelease, copy.a.PreviousRelease = "invalid", ""
			e.Authorization = copy.sign(t)
		},
		"reversed releases": func(e *upgradeIssuerEntry) {
			copy := *f
			copy.a = signed.Payload
			copy.a.CPRelease, copy.a.PreviousRelease = copy.a.PreviousRelease, copy.a.CPRelease
			e.Authorization = copy.sign(t)
		},
		"duplicate grant": func(e *upgradeIssuerEntry) { e.Authorization = first },
		"reissued ID": func(e *upgradeIssuerEntry) {
			var original upgradeAuthorization
			if err := json.Unmarshal(first, &original); err != nil {
				t.Fatal(err)
			}
			copy := *f
			copy.a = original.Payload
			copy.a.IssuedAt, copy.a.ExpiresAt = f.now, f.now.Add(time.Minute)
			e.Authorization = copy.sign(t)
		},
		"earlier time": func(e *upgradeIssuerEntry) {
			copy := *f
			copy.a.IssuedAt = copy.a.IssuedAt.Add(-time.Minute)
			copy.a.ExpiresAt = copy.a.IssuedAt.Add(time.Minute)
			e.Authorization = copy.sign(t)
		},
		"wrong node": func(e *upgradeIssuerEntry) { copy := *f; copy.a.NodeID = admin; e.Authorization = copy.sign(t) },
		"signature": func(e *upgradeIssuerEntry) {
			bad := signed
			bad.Signature = "invalid"
			e.Authorization = upgradeJSON(t, bad)
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := row2
			change(&changed)
			raw := encode(changed)
			check(t, prefix, upgradeIssuerHead{2, hash([]byte(raw))}, []string{raw1, raw}, upgradeConsumption{}, false)
		})
	}
}
