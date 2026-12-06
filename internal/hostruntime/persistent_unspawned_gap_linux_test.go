//go:build linux

package hostruntime

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Review rv888 (#888) mutation survivors: M08 (validFor's helper binding) and M10
// (a record-only launch beside an unreleased pool allocation).

func TestTransitionUnspawnedRecordBindsPreparedHelper(t *testing.T) {
	_, _, prepared, record := unspawnedNeverFixture(t, false)
	if !record.validFor(prepared) {
		t.Fatal("fixture record does not bind its prepared ownership")
	}
	for name, change := range map[string]func(*PersistentOwnership){
		"helper-pid":         func(p *PersistentOwnership) { p.Helper.PID++ },
		"helper-start-ticks": func(p *PersistentOwnership) { p.Helper.StartTicks++ },
	} {
		other := prepared
		change(&other)
		if record.validFor(other) {
			t.Fatal("unspawned record bound a prepared ownership of another helper:", name)
		}
	}
}

func TestTransitionUnspawnedRecordOnlyRefusesUnreleasedAllocation(t *testing.T) {
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Skip("takes the host network transaction lock: disposable container only")
	}
	for _, tool := range []string{"/usr/sbin/nft", "/usr/sbin/ip"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("needs ip and nft (privileged-transition-guard.sh installs them):", tool)
		}
	}
	requirePoolTransactionLock(t)
	id := strings.Repeat("c", 32)
	p, _ := unspawnedRecordWorkspace(t, id)
	p.networkWorkspace = t.TempDir()
	if err := os.Chmod(p.networkWorkspace, 0700); err != nil {
		t.Fatal(err)
	}
	claim := poolClaim{Version: 1, ID: id, Namespace: "ac-persistent-" + id, Slot: 1, Owner: strings.Repeat("b", 64), Uplink: "eth0", CreatedAt: time.Now().UTC(), HostPolicySHA256: strings.Repeat("c", 64), NamespacePolicySHA256: strings.Repeat("d", 64), HostIfIndex: 42}
	if err := writePool(p.networkWorkspace, ".intent.json", poolBase(claim)); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(p.Workspace, "persistent-ownership", id+unspawnedSuffix)
	if found, err := settleUnspawned(context.Background(), p, id, ""); !found || err == nil {
		t.Fatal("a record-only launch settled beside its unreleased allocation", found, err)
	}
	if _, err := os.Lstat(record); err != nil {
		t.Fatal("record removed by a refused settlement", err)
	}
	// Released, the same launch settles: the refusal above was the pool entry.
	for _, phase := range []string{".active.json", ".released.json"} {
		if err := writePool(p.networkWorkspace, phase, claim); err != nil {
			t.Fatal(err)
		}
	}
	if found, err := settleUnspawned(context.Background(), p, id, ""); !found || err != nil {
		t.Fatal("record-only settlement after the release", found, err)
	}
	if _, err := os.Lstat(record); !os.IsNotExist(err) {
		t.Fatal("record left after the settlement", err)
	}
}
