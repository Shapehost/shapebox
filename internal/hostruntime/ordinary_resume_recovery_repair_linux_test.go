//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func repairDiskCommand(c OrdinaryResumeRecoveryCommand, sequence int, id, priorID, priorHash string) OrdinaryResumeRecoveryRepairCommand {
	issued := c.NotBefore.Add(time.Duration(sequence) * time.Second)
	return OrdinaryResumeRecoveryRepairCommand{Version: 1, Sequence: sequence, RepairID: id, Command: c, PriorExecutionSHA256: priorHash, PriorRepairID: priorID, IssuedAt: issued, NotBefore: issued.Add(OrdinaryResumeRecoveryGrantDrain)}
}
func prepareRepairDisk(t *testing.T, f *PersistentFleet, c OrdinaryResumeRecoveryRepairCommand, public string, lifetime time.Duration) OrdinaryResumeRecoveryRepairExecution {
	t.Helper()
	now := time.Now().UTC()
	q := OrdinaryResumeRecoveryRepairPreparationRequest{Version: 1, Repair: c, Request: OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c.Command, IssuedAt: now, ExpiresAt: now.Add(lifetime)}}
	p, err := f.PrepareOrdinaryResumeRecoveryRepair(context.Background(), q, public)
	if err != nil {
		t.Fatal("repair prepare", err)
	}
	return OrdinaryResumeRecoveryRepairExecution{Repair: c, Preparation: p}
}
func TestOrdinaryRepairUndeliveredGenerationAndLateReplay(t *testing.T) {
	f, c, public := ordinaryRecoveryDiskFixture(t)
	original := prepareOrdinaryDisk(t, f, c, public)
	_, err := f.executeOrdinaryResumeRecovery(context.Background(), original, func(p string) error {
		if p == "execution_intent_published" {
			return ErrRecoveryRequired
		}
		return nil
	})
	if err == nil {
		t.Fatal("original interruption not reached")
	}
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	dir := filepath.Join(m.p.Workspace, "persistent-checkpoints")
	originalPath := filepath.Join(dir, c.Resume.Identity.OperationID+".ordinary-execution-intent.json")
	originalBytes, err := os.ReadFile(originalPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = checkpointResumeFence(dir, c.Resume.Identity.OperationID); err == nil {
		t.Fatal("execution-before-fence allowed original resume")
	}
	one := repairDiskCommand(c, 1, strings.Repeat("8", 32), "", original.SHA256())
	e1 := prepareRepairDisk(t, f, one, public, time.Minute)
	_, err = f.executeOrdinaryResumeRecoveryRepair(context.Background(), e1, func(p string) error {
		if p == "inventory_published" {
			return ErrRecoveryRequired
		}
		return nil
	})
	if err == nil {
		t.Fatal("repair1 interruption not reached")
	}
	onePath := filepath.Join(dir, one.RepairID+".ordinary-repair-intent.json")
	oneBytes, err := os.ReadFile(onePath)
	if err != nil {
		t.Fatal(err)
	}
	two := repairDiskCommand(c, 2, strings.Repeat("9", 32), one.RepairID, e1.SHA256())
	e2 := prepareRepairDisk(t, f, two, public, 500*time.Millisecond)
	// The helper prepared gen2, but its execution was never delivered. Expiry
	// releases the real session locks; no generation2 intent is manufactured.
	time.Sleep(time.Until(e2.Preparation.Preparation.ExpiresAt) + 20*time.Millisecond)
	twoPath := filepath.Join(dir, two.RepairID+".ordinary-repair-intent.json")
	if _, err = os.Stat(twoPath); !os.IsNotExist(err) {
		t.Fatal("undelivered generation written", err)
	}
	three := repairDiskCommand(c, 3, strings.Repeat("a", 32), two.RepairID, e2.SHA256())
	e3 := prepareRepairDisk(t, f, three, public, time.Minute)
	_, err = f.executeOrdinaryResumeRecoveryRepair(context.Background(), e3, func(p string) error {
		if p == "resources_drained" {
			return ErrRecoveryRequired
		}
		return nil
	})
	if err == nil {
		t.Fatal("repair3 interruption not reached")
	}
	now := time.Now().UTC()
	late := OrdinaryResumeRecoveryRepairPreparationRequest{Version: 1, Repair: two, Request: OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}}
	if _, err = f.PrepareOrdinaryResumeRecoveryRepair(context.Background(), late, public); err == nil {
		t.Fatal("late generation2 acquired authority")
	}
	four := repairDiskCommand(c, 4, strings.Repeat("b", 32), three.RepairID, e3.SHA256())
	e4 := prepareRepairDisk(t, f, four, public, time.Minute)
	terminal, err := f.ExecuteOrdinaryResumeRecoveryRepair(context.Background(), e4)
	if err != nil || !e4.AcceptsResult(terminal) {
		t.Fatal("repair4 completion", err)
	}
	replay, found, err := f.LookupOrdinaryResumeRecoveryRepair(context.Background(), four)
	if err != nil || !found || replay.SHA256() != terminal.SHA256() {
		t.Fatal("repair4 receipt replay", err)
	}
	if _, found, err = f.LookupOrdinaryResumeRecoveryRepair(context.Background(), three); err != nil || found {
		t.Fatal("repair3 adopted generation4 terminal", err)
	}
	for path, before := range map[string][]byte{originalPath: originalBytes, onePath: oneBytes} {
		after, e := os.ReadFile(path)
		if e != nil || string(after) != string(before) {
			t.Fatal("prior intent changed", path, e)
		}
	}
	if _, err = os.Stat(twoPath); !os.IsNotExist(err) {
		t.Fatal("generation2 was backfilled")
	}
}
func TestOrdinaryRepairBeforeOriginalExecutionDelivery(t *testing.T) {
	f, c, public := ordinaryRecoveryDiskFixture(t)
	now := time.Now().UTC()
	request := OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(500 * time.Millisecond)}
	prep, err := f.PrepareOrdinaryResumeRecovery(context.Background(), request, public)
	if err != nil {
		t.Fatal(err)
	}
	original := OrdinaryResumeRecoveryExecution{Command: c, Preparation: prep}
	time.Sleep(time.Until(prep.ExpiresAt) + 20*time.Millisecond)
	repair := repairDiskCommand(c, 1, strings.Repeat("8", 32), "", original.SHA256())
	e := prepareRepairDisk(t, f, repair, public, time.Minute)
	receipt, err := f.ExecuteOrdinaryResumeRecoveryRepair(context.Background(), e)
	if err != nil || !e.AcceptsResult(receipt) {
		t.Fatal("undelivered original repair", err)
	}
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	if _, err = os.Stat(filepath.Join(m.p.Workspace, "persistent-checkpoints", c.Resume.Identity.OperationID+".ordinary-execution-intent.json")); !os.IsNotExist(err) {
		t.Fatal("original execution was fabricated")
	}
}
