package soak

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestKernelEvidenceSpansEntireRun(t *testing.T) {
	a, b := overlapping()
	a.finalReserved = 1
	da, db := writeRun(t, a), writeRun(t, b)
	node := newNodeFixture(t)
	base, final := node.collect("n"), node.collect("n")
	for _, tc := range []struct {
		name             string
		before, after    time.Time
		single, combined bool
	}{
		{"complete", at(a.started), at(b.finished), true, true},
		{"late baseline", at(a.started).Add(time.Nanosecond), at(b.finished), false, false},
		{"early final", at(a.started), at(a.finished).Add(-time.Nanosecond), false, false},
		{"another tenant still running", at(a.started), at(a.finished), true, false},
		{"before both workloads", at(-2), at(-1), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base.Taken, final.Taken = tc.before, tc.after
			writeInv(t, da, "n"+InventoryBaseline, base)
			writeInv(t, da, "n"+InventoryFinal, final)
			one, err := BuildReport(da)
			if err != nil {
				t.Fatal(err)
			}
			both, err := Combine([]string{db, da})
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range []struct {
				rep  Report
				want bool
			}{{one, tc.single}, {both, tc.combined}} {
				if r.rep.Pass != r.want || len(r.rep.Kernel) != 1 || (!r.want && r.rep.Kernel[0].Status != InventoryIncomplete) {
					t.Fatalf("expected pass=%t, observed pass=%t kernel=%+v", r.want, r.rep.Pass, r.rep.Kernel)
				}
			}
		})
	}
}

func TestKernelConflictingSameTimeCaptures(t *testing.T) {
	a, b := overlapping()
	b.started = a.started
	da, db := writeRun(t, a), writeRun(t, b)
	node := newNodeFixture(t)
	clean := node.collect("n")
	node.addVM(1)
	dirty := node.collect("n")
	clean.Taken = at(-1)
	writeInv(t, da, "n"+InventoryBaseline, clean)
	clean.Taken, dirty.Taken = at(17), at(17)
	writeInv(t, da, "n"+InventoryFinal, clean)
	writeInv(t, db, "n"+InventoryFinal, clean)
	if rep, err := Combine([]string{da, db}); err != nil || !rep.Pass {
		t.Fatal("identical copies", err)
	}
	writeInv(t, db, "n"+InventoryFinal, dirty)
	for _, dirs := range [][]string{{da, db}, {db, da}} {
		rep, err := Combine(dirs)
		if err != nil || rep.Pass || len(rep.Kernel) != 1 || rep.Kernel[0].Status != InventoryIncomplete {
			t.Fatalf("conflicting inventories %v %+v", err, rep.Kernel)
		}
	}
}

func TestKernelRejectsAmbiguousFile(t *testing.T) {
	node := newNodeFixture(t)
	inv := node.collect("n")
	path := filepath.Join(t.TempDir(), "inventory.json")
	b, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{
		`"tap":null`,
		`"tap":["tap1"],"tap":[]`,
		`"tap":["tap1","tap1"]`,
		`"tap":["tap2","tap1"]`,
		`"tap":[""]`,
		strings.Replace(string(b), `"node":`, `"Node":`, 1),
		string(b) + "{}",
	} {
		raw := change
		if !strings.HasPrefix(change, "{") {
			raw = strings.Replace(string(b), `"tap":[]`, change, 1)
		}
		if raw == string(b) {
			t.Fatal("fixture unchanged")
		}
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadInventoryFile(path); err == nil {
			t.Errorf("accepted %.40s", change)
		}
	}
}

func TestKernelInventoryBounds(t *testing.T) {
	inv := newNodeFixture(t).collect("n")
	path := filepath.Join(t.TempDir(), "inventory.json")
	if err := WriteInventory(path, inv); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, maxInventoryBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInventoryFile(path); err == nil {
		t.Fatal("oversized file accepted")
	}
	inv.Objects[KindTap] = make([]string, inventoryLimit+1)
	if err := WriteInventory(path, inv); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatal("oversized kind written", err)
	}
}
