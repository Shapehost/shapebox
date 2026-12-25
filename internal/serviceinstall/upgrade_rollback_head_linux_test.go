package serviceinstall

import (
	"slices"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Exercise the live comparison after history authentication. No receipt
// entry chooses a file or process for the scan.
func TestInstalledRollbackHead(t *testing.T) {
	for _, name := range []string{
		"initial", "forwarding", "after_completion", "compact", "compact_after", "compact_only",
		"staged_digest", "staged_inode", "helper_digest", "helper_size", "prior_agent", "prior_inode",
		"cgroup", "generation", "body", "owner", "mode", "device", "inode", "size", "order", "missing", "extra",
	} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			e := f.e
			helper := upgradeHelperProcess{pid: 42, start: 9, executable: upgradeJournalStamp{Dev: 1, Ino: 2, Size: 3}, digest: e.Installed.Agent.SHA256}
			unit := unitPath(helperUnitName)
			paths := []string{configRoot + "/preflight.json", unit}
			if name == "forwarding" {
				paths = append(paths, unitPath(networkUnitName))
			}
			paths = append(paths, unitPath(nodeUnitName))
			var forms upgradeFormScan
			forms.files[1] = make(map[string]upgradeBackupFile)
			forms.stamps[1] = make(map[string]upgradeJournalStamp)
			var files []upgradegrant.ReceiptFile
			for i, path := range paths {
				mode := uint32(0644)
				if i == 0 {
					mode = 0600
				}
				stamp := upgradeJournalStamp{Dev: 1, Ino: uint64(10 + i), Size: int64(len(path))}
				forms.files[1][path] = upgradeBackupFile{body: path, mode: mode}
				forms.stamps[1][path] = stamp
				files = append(files, upgradegrant.ReceiptFile{Path: path, SHA256: hash([]byte(path)), Device: stamp.Dev, Inode: stamp.Ino, Mode: mode})
			}
			agent := func(digest string, ino uint64) upgradegrant.ReceiptFile {
				return upgradegrant.ReceiptFile{Path: releaseRoot + "/releases/" + digest + "/node-agent", SHA256: digest, Device: 1, Inode: ino, Mode: 0555}
			}
			binding := upgradeReplayBinding{FromReceiptSHA256: hash([]byte("parent")), PlanSHA256: hash([]byte("plan")), AuthorizationSHA256: hash([]byte("grant"))}
			stages := append(upgradegrant.CompletedStages()[:6], "rollback_intent")
			evidence := upgradegrant.Completion{
				Version: 1, Class: "ii", Ready: "not_claimed",
				FromManifestSHA256: hash([]byte("source")), ToManifestSHA256: f.b.ManifestSHA256,
				FromGenerationSHA256: hash([]byte("before")), ToGenerationSHA256: e.Generation.SHA256(),
				Files: append(slices.Clone(files), agent(f.b.TargetAgentSHA256, 3)),
			}
			for range stages {
				evidence.StageTimes = append(evidence.StageTimes, f.now)
			}
			rollback := upgradegrant.RollbackReceipt{
				UnverifiedReceipt:   upgradegrant.UnverifiedReceipt{Binding: binding, Stages: stages, LastStageSHA256: hash([]byte("intent")), Outcome: "rolled_back", Evidence: evidence},
				RestoredCgroupInode: e.Generation.CgroupInode, VerifiedAt: f.now,
			}
			old := evidence
			old.ToManifestSHA256, old.FromManifestSHA256 = evidence.FromManifestSHA256, hash([]byte("older"))
			old.FromGenerationSHA256, old.ToGenerationSHA256 = hash([]byte("older generation")), evidence.FromGenerationSHA256
			old.Files = append(slices.Clone(files), agent(helper.digest, 2))
			old.Files[1].Inode += 100
			old.StageTimes = nil
			for range upgradegrant.CompletedStages() {
				old.StageTimes = append(old.StageTimes, f.now.Add(-time.Hour))
			}
			completed := upgradeJournalReceipt{Binding: binding, Stages: upgradegrant.CompletedStages(), LastStageSHA256: hash([]byte("completed")), Outcome: "completed", Completion: &old}
			compact := upgradeJournalReceipt{Binding: binding, Stages: stages, LastStageSHA256: rollback.LastStageSHA256, Outcome: "rolled_back"}
			if !completed.ValidCompletion() || !rollback.Valid() {
				t.Fatal("invalid fixture")
			}
			j := &upgradeJournalSnapshot{records: make(map[string]map[string]string)}
			add := func(dir string, receipt any) {
				j.attempts = append(j.attempts, dir)
				j.records[dir] = map[string]string{"receipt.json": string(upgradeJSON(t, receipt))}
			}
			ok := false
			body, stamp := forms.files[1][unit], forms.stamps[1][unit]
			switch name {
			case "initial", "forwarding", "after_completion", "compact_after", "compact_only":
				ok = true
			case "compact":
				// Compact rollback cannot excuse drift from a completed head.
			case "staged_digest":
				evidence.Files[len(files)] = agent(helper.digest, 3)
			case "staged_inode":
				evidence.Files[len(files)] = agent(f.b.TargetAgentSHA256, helper.executable.Ino)
			case "helper_digest":
				helper.digest = f.b.TargetAgentSHA256
			case "helper_size":
				helper.executable.Size++
			case "prior_agent":
				old.Files[len(files)] = agent(hash(nil), 2)
			case "prior_inode":
				old.Files[len(files)].Inode++
			case "cgroup":
				rollback.RestoredCgroupInode++
			case "generation":
				rollback.Evidence.ToGenerationSHA256 = hash(nil)
			case "body":
				body.body = "!" + unit[1:]
			case "owner":
				body.uid++
			case "mode":
				body.mode = 0600
			case "device":
				stamp.Dev++
			case "inode":
				stamp.Ino += 100
			case "size":
				stamp.Size++
			case "order":
				evidence.Files[0], evidence.Files[1] = evidence.Files[1], evidence.Files[0]
			case "missing":
				delete(forms.files[1], paths[0])
			case "extra":
				forms.stamps[1]["other"] = stamp
			}
			forms.files[1][unit], forms.stamps[1][unit] = body, stamp
			switch name {
			case "after_completion", "prior_agent", "prior_inode", "compact":
				add("completed", completed)
			}
			if name != "compact" && name != "compact_only" {
				add("rollback", rollback)
			}
			if name == "compact" || name == "compact_only" || name == "compact_after" {
				add("compact", compact)
			}
			if matchesInstalledHead(j, helper, forms, e) != ok {
				t.Fatal("unexpected installed head comparison")
			}
		})
	}
}
