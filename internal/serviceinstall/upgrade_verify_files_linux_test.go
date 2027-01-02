package serviceinstall

import (
	"maps"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

type rebootFileReviewFixture struct {
	proof    upgradeHistoricalProof
	plan     upgradeJournalPlan
	c        rebootCheckpoint
	receipt  upgradegrant.RebootRollbackReceipt
	records  map[string]string
	forms    upgradeFormScan
	releases interruptedReleaseStamps
}

func newRebootFileReviewFixture(t *testing.T) rebootFileReviewFixture {
	t.Helper()
	f := newUpgradeFixture(t)
	f.now = time.Now().UTC().Truncate(time.Second).Add(-2 * time.Minute)
	f.a.IssuedAt, f.a.ExpiresAt = f.now, f.now.Add(30*time.Minute)
	p := f.e.Installed
	p.Config.ResourceEnvelope = false
	p.Config.Installer.EnableService = false
	raw := upgradeJSON(t, p.Config.Installer)
	p.HelperPreflight.SHA256 = hash(raw)
	p = sealFixture(p)
	f.e.Installed, f.e.Generation.ResourceEnvelope = p, nil
	f.b.FromPlanSHA256, f.b.GenerationSHA256 = p.Digest, f.e.Generation.SHA256()
	f.a.GenerationSHA256 = f.b.GenerationSHA256
	f.initial.ManifestSHA256 = hash([]byte("original release"))
	initial, err := PlanFileBytes(p)
	journalOK(t, err)
	const preflight = configRoot + "/preflight.json"
	from, err := DeriveTeardownFile(p, preflight, raw)
	journalOK(t, err)
	target, ok := upgradedPlan(p, f.e.Manifest)
	if !ok {
		t.Fatal("upgrade target")
	}
	records, rollback := fullRollbackRecords(t, f, 7, target, from)
	receipt := upgradegrant.RebootRollbackReceipt{
		RollbackReceipt: rollback, RebootVersion: 1, PreviousBootID: hiBootA, BootID: hiBootB,
		CheckpointSHA256: hash([]byte("checkpoint")), DecisionSHA256: hash([]byte("decision")),
		HelperInvocation: hash([]byte("helper"))[:32], NodeInvocation: hash([]byte("node"))[:32],
		HeartbeatSequence: 11, QualificationSHA256: hash([]byte("qualification")), RecoveredAt: rollback.Evidence.StageTimes[7],
	}
	var plan upgradeJournalPlan
	if !canonicalUpgradeRecord(records["plan.json"], &plan) || !receipt.Valid() {
		t.Fatal("reboot file fixture")
	}
	records["receipt.json"] = string(upgradeJSON(t, receipt))
	stamp := func(ino uint64, size int64) upgradeJournalStamp {
		return upgradeJournalStamp{Dev: 1, Ino: ino, Size: size}
	}
	releases := interruptedReleaseStamps{
		parents:   [3]upgradeJournalStamp{stamp(1, 4096), stamp(2, 4096), stamp(3, 4096)},
		installed: [2]upgradeJournalStamp{stamp(4, 4096), stamp(5, 3)},
		target:    [2]upgradeJournalStamp{stamp(6, 4096), stamp(203, 3)}, targetPresent: true,
	}
	source := map[string]upgradeBackupFile{
		unitPath(nodeUnitName):   {body: p.NodeUnit, mode: 0644},
		unitPath(helperUnitName): {body: p.HelperUnit, mode: 0644},
		preflight:                {body: string(from), mode: 0600},
	}
	forms := upgradeFormScan{
		dirs:   [3]upgradeJournalStamp{stamp(7, 4096), stamp(8, 4096), stamp(9, 4096)},
		files:  [2]map[string]upgradeBackupFile{source, maps.Clone(source)},
		stamps: [2]map[string]upgradeJournalStamp{{}, {}},
	}
	c := rebootCheckpoint{InitialPlan: string(initial), Preflight: string(raw)}
	pins := &c.Files
	pins.Source, pins.Target, pins.Parents = releases.installed, releases.target, releases.parents
	pins.Backups[0], pins.Live[0], pins.Config = forms.dirs[0], forms.dirs[1], forms.dirs[2]
	for i, path := range []string{unitPath(nodeUnitName), unitPath(helperUnitName), preflight} {
		size := int64(len(source[path].body))
		pins.Backups[i+1], pins.Live[i+1] = stamp(20+uint64(i), size), stamp(30+uint64(i), size)
		forms.stamps[0][path], forms.stamps[1][path] = pins.Backups[i+1], stamp(202-uint64(i), size)
	}
	// Both live directories changed during restoration.
	forms.dirs[1].Changed.Sec++
	forms.dirs[2].Size++
	return rebootFileReviewFixture{upgradeHistoricalProof{f.e, f.now}, plan, c, receipt, records, forms, releases}
}

func TestVerifyRebootFiles(t *testing.T) {
	node, helper := unitPath(nodeUnitName), unitPath(helperUnitName)
	for name, mutate := range map[string]func(*rebootFileReviewFixture){
		"restored":          nil,
		"forwarding":        func(v *rebootFileReviewFixture) { v.proof.Installed.Forwarding = &ForwardingPlan{} },
		"autostart":         func(v *rebootFileReviewFixture) { v.proof.Installed.Config.Installer.EnableService = true },
		"envelope":          func(v *rebootFileReviewFixture) { v.proof.Installed.Config.ResourceEnvelope = true },
		"missing receipt":   func(v *rebootFileReviewFixture) { delete(v.records, "receipt.json") },
		"changed preflight": func(v *rebootFileReviewFixture) { v.c.Preflight += " " },
		"backup identity":   func(v *rebootFileReviewFixture) { v.c.Files.Backups[1].Changed.Sec++ },
		"backup directory":  func(v *rebootFileReviewFixture) { v.forms.dirs[0].Changed.Sec++ },
		"unit directory":    func(v *rebootFileReviewFixture) { v.forms.dirs[1].Ino++ },
		"config directory":  func(v *rebootFileReviewFixture) { v.forms.dirs[2].Dev++ },
		"missing backup":    func(v *rebootFileReviewFixture) { delete(v.forms.files[0], node) },
		"extra stamp":       func(v *rebootFileReviewFixture) { v.forms.stamps[0]["extra"] = v.forms.stamps[0][node] },
		"backup permissions": func(v *rebootFileReviewFixture) {
			file := v.forms.files[0][node]
			file.uid = 1
			v.forms.files[0][node] = file
		},
		"substituted originals": func(v *rebootFileReviewFixture) {
			file := v.forms.files[0][helper]
			file.body = "X" + file.body[1:]
			v.forms.files[0][helper], v.forms.files[1][helper] = file, file
			v.receipt.Evidence.Files[1].SHA256 = hash([]byte(file.body))
		},
		"candidate retained": func(v *rebootFileReviewFixture) {
			target, _ := upgradedPlan(v.proof.Installed, v.proof.Manifest)
			v.forms.files[1][node] = upgradeBackupFile{body: target.NodeUnit, mode: 0644}
			v.receipt.Evidence.Files[2].SHA256 = hash([]byte(target.NodeUnit))
		},
		"restored inode":         func(v *rebootFileReviewFixture) { v.receipt.Evidence.Files[1].Inode += 10 },
		"restored digest":        func(v *rebootFileReviewFixture) { v.receipt.Evidence.Files[2].SHA256 = hash([]byte("substitution")) },
		"candidate inode reused": func(v *rebootFileReviewFixture) { v.c.Files.Live[1] = v.forms.stamps[1][node] },
		"source changed":         func(v *rebootFileReviewFixture) { v.releases.installed[1].Changed.Sec++ },
		"source size": func(v *rebootFileReviewFixture) {
			v.releases.installed[1].Size++
			v.c.Files.Source = v.releases.installed
		},
		"source alias": func(v *rebootFileReviewFixture) {
			v.releases.installed[1] = v.releases.target[1]
			v.c.Files.Source = v.releases.installed
		},
		"staged identity": func(v *rebootFileReviewFixture) { v.receipt.Evidence.Files[3].Inode++ },
		"missing staged":  func(v *rebootFileReviewFixture) { v.releases.targetPresent = false },
		"staged size":     func(v *rebootFileReviewFixture) { v.plan.Binding.TargetAgentSize++ },
		"release parent":  func(v *rebootFileReviewFixture) { v.releases.parents[2].Ino++ },
	} {
		t.Run(name, func(t *testing.T) {
			v := newRebootFileReviewFixture(t)
			var want error
			if mutate != nil {
				mutate(&v)
				want = ErrRecoveryRequired
			}
			if got := verifyRebootFiles(v.proof, v.plan, v.c, v.receipt, v.records, v.forms, v.releases); got != want {
				t.Fatalf("verifyRebootFiles returned %v, want %v", got, want)
			}
		})
	}
}
