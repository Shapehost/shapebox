package serviceinstall

import (
	"maps"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestRebootSwappedHealthPins(t *testing.T) {
	p, plan := rebootStartFixture(t)
	genesis := initialUpgradeIssuerHead(p.NodeID, p.HeadReceiptSHA256)
	row := upgradeIssuerEntry{1, genesis.SHA256, strings.Repeat("e", 32), hash([]byte("request")), upgradeJSON(t, plan.Authorization)}
	c := rebootCheckpoint{Issuer: string(upgradeJSON(t, row)), Certificate: [32]byte{1}}
	got := c.healthPins(p, "test_schema")
	want := rebootHealthPins{Node: p.NodeID, Schema: "test_schema", InstallSHA256: p.HeadReceiptSHA256,
		IssuerHeadSHA256: hash([]byte(c.Issuer)), SourceGeneration: plan.Binding.GenerationSHA256,
		HelperSHA256: p.Generation.HelperSHA256, Certificate: c.Certificate, CertificateExpires: p.CertificateExpires}
	if got != want || got.binding() == "" || got.HelperSHA256 == plan.Binding.TargetAgentSHA256 || got.fresh() {
		t.Fatal("expected only the pre-reboot identity and source generation")
	}
	if c.healthPins(p, "other_schema").binding() == got.binding() {
		t.Fatal("schema change retained the baseline")
	}
	c.Issuer += " "
	if c.healthPins(p, got.Schema).binding() == got.binding() {
		t.Fatal("issuer change retained the baseline")
	}
}

func TestRebootSwappedJournal(t *testing.T) {
	f := newUpgradeFixture(t)
	f.e.Installed.Config.ResourceEnvelope = false
	f.e.Installed = sealFixture(f.e.Installed)
	f.b.FromPlanSHA256 = f.e.Installed.Digest
	f.e.Generation.ResourceEnvelope = nil
	f.e.Generation.WorkspaceDevice, f.e.Generation.WorkspaceFilesystemUUID = 7, hiUUIDA
	// Use a real signed fixture and the original helper's measured preflight.
	legacyRestoreSource(t, f)
	p := f.e.Installed
	target, ok := upgradedPlan(p, f.e.Manifest)
	if !ok {
		t.Fatal("target plan")
	}
	from, to, ok := upgradedPreflights(p, target, f.initial)
	if !ok {
		t.Fatal("installed preflights")
	}
	done, err := DecodeInstallCompletion(p, []byte(f.initial.Completion))
	journalOK(t, err)
	base := rebootCheckpoint{Version: 1, InitialPlan: f.initial.Plan, Preflight: f.initial.HelperPreflight, Certificate: [32]byte{1}}
	base.Agent = upgradeJournalStamp{Dev: done.State.Device, Ino: done.State.Inode}
	for _, file := range done.Files {
		if file.Path == installedAgentPath(p) {
			base.Files.Source[1] = upgradeJournalStamp{Dev: file.Device, Ino: file.Inode, Size: installedUpgradeAgentSize(p)}
		}
	}
	base.Files.Target[1] = upgradeJournalStamp{Dev: 1, Ino: 111, Size: f.b.TargetAgentSize}
	for i, body := range []string{p.NodeUnit, p.HelperUnit, string(from)} {
		base.Files.Backups[i+1] = upgradeJournalStamp{Dev: 1, Ino: uint64(120 + i), Size: int64(len(body))}
	}
	for i, body := range []string{target.NodeUnit, target.HelperUnit, string(to)} {
		base.Files.Live[i+1] = upgradeJournalStamp{Dev: 1, Ino: uint64(130 + i), Size: int64(len(body))}
	}
	for i := range base.Times {
		base.Times[i] = f.now.Add(time.Duration(i) * time.Second)
	}
	for _, fault := range []string{
		"exact", "bad-signature", "issuer", "authorization", "future-grant", "generation", "policy", "previous-release",
		"consumed", "floor", "enabled", "wrong-signal", "wrong-stage", "last-stage", "altered-link",
		"intent-time", "time-reversed", "time-after-baseline", "expired-certificate", "another-attempt", "extra-record",
		"no-journal", "missing-stamp", "changed-stamp", "intent", "completion", "noncanonical-completion",
		"preflight-digest", "initial-plan", "preflight-source", "source-device", "source-inode", "state-inode",
		"target-size", "aliased-files", "backup-size", "live-size", "forwarding",
	} {
		t.Run(fault, func(t *testing.T) {
			attempt, c := *f, base
			other := hash([]byte("other"))
			// Re-sign and re-link selected changes so the historical comparisons,
			// not a stale plan hash, have to reject them.
			switch fault {
			case "bad-signature":
				attempt.domain = "wrong domain"
			case "future-grant":
				attempt.a.IssuedAt = attempt.now.Add(time.Minute)
			case "policy":
				attempt.e.Generation.PreflightPolicySHA256 = other
				attempt.a.GenerationSHA256 = attempt.e.Generation.SHA256()
				attempt.b.GenerationSHA256 = attempt.a.GenerationSHA256
			case "previous-release":
				attempt.a.PreviousRelease = "v1.2.0"
			case "noncanonical-completion":
				attempt.initial.Completion += "\n"
			case "preflight-digest":
				attempt.initial.Completion = strings.Replace(attempt.initial.Completion, hash(from), other, 1)
			}
			attempt.e.HeadReceiptSHA256 = hash([]byte(attempt.initial.Completion))
			attempt.b.FromReceiptSHA256 = attempt.e.HeadReceiptSHA256
			proof := upgradeHistoricalProof{attempt.e, attempt.now}
			records := upgradeRecords(t, &attempt, upgradeReplayAttempt{Stages: upgradegrant.CompletedStages()[:7]})
			delete(records, "receipt.json")
			c.Stop = rebootSwapStop{Stage: "swapped", Count: 7, Signal: 9, Plan: hash([]byte(records["plan.json"])),
				Authorization: attempt.b.AuthorizationSHA256, Generation: attempt.b.GenerationSHA256, LastStage: hash([]byte(records["swapped.json"]))}
			genesis := initialUpgradeIssuerHead(proof.NodeID, proof.HeadReceiptSHA256)
			row := upgradeIssuerEntry{1, genesis.SHA256, strings.Repeat("e", 32), hash([]byte("request")), attempt.sign(t)}
			c.Issuer = string(upgradeJSON(t, row))
			c.Baseline = rebootBaseline{Sequence: 6, Epoch: 1, HeartbeatAt: f.now, CapturedAt: c.Times[6].Add(time.Millisecond),
				CapabilitiesSHA256: other, BindingSHA256: c.healthPins(proof, "test_schema").binding()}
			dir := "0001-" + c.Stop.Plan
			j := &upgradeJournalSnapshot{attempts: []string{dir}, records: map[string]map[string]string{dir: records},
				install: map[string]string{"intent.json": string(installIntentBytes(p)), "complete.json": attempt.initial.Completion},
				stamps:  make(map[string]upgradeJournalStamp)}
			root := proof.Host.DataDir
			active := root + "/service-upgrade/" + dir
			add := func(path, raw string) {
				j.stamps[path] = upgradeJournalStamp{Dev: 1, Ino: uint64(300 + len(j.stamps)), Size: int64(len(raw))}
			}
			for _, path := range []string{root + "/service-install", root + "/service-upgrade", active} {
				add(path, "")
			}
			for name, raw := range j.install {
				add(root+"/service-install/"+name, raw)
			}
			for name, raw := range records {
				add(active+"/"+name, raw)
			}
			c.Stamps = maps.Clone(j.stamps)
			switch fault {
			case "issuer":
				row.Parent = other
				c.Issuer = string(upgradeJSON(t, row))
			case "authorization":
				c.Stop.Authorization = other
			case "generation":
				c.Stop.Generation = other
			case "consumed":
				proof.Consumed = upgradeConsumption{other: strings.Repeat("e", 32)}
			case "floor":
				proof.DataFloor = proof.Manifest.Version
			case "enabled":
				proof.Installed.Config.Installer.EnableService = true
			case "wrong-signal":
				c.Stop.Signal = 0
			case "wrong-stage":
				c.Stop.Count--
			case "last-stage":
				c.Stop.LastStage = other
			case "altered-link":
				records["staged.json"] = records["intent.json"]
			case "intent-time":
				c.Times[0] = c.Times[1]
			case "time-reversed":
				c.Times[4] = c.Times[2]
			case "time-after-baseline":
				c.Times[6] = c.Baseline.CapturedAt.Add(time.Nanosecond)
			case "expired-certificate":
				proof.CertificateExpires = c.Baseline.CapturedAt
			case "another-attempt":
				j.attempts = append(j.attempts, "0002-"+other)
			case "extra-record":
				records["rollback_intent.json"] = records["swapped.json"]
			case "no-journal":
				j = nil
			case "missing-stamp":
				delete(j.stamps, active)
				delete(c.Stamps, active)
			case "changed-stamp":
				j.stamps[active] = j.stamps[active+"/plan.json"]
			case "intent":
				j.install["intent.json"] += " "
			case "completion":
				j.install["complete.json"] += " "
			case "initial-plan":
				c.InitialPlan += " "
			case "preflight-source":
				c.Preflight += " "
			case "source-device":
				c.Files.Source[1].Dev++
			case "source-inode":
				c.Files.Source[1].Ino++
			case "state-inode":
				c.Agent.Ino++
			case "target-size":
				c.Files.Target[1].Size++
			case "aliased-files":
				c.Files.Target[1] = c.Files.Source[1]
			case "backup-size":
				c.Files.Backups[1].Size++
			case "live-size":
				c.Files.Live[3].Size++
			case "forwarding":
				c.Files.Live[4] = c.Files.Live[1]
			}
			got, ok := c.swappedJournal(j, proof)
			if fault == "exact" {
				if !ok || got.Binding != attempt.b || string(upgradeJSON(t, got)) != records["plan.json"] {
					t.Fatal("original swapped attempt refused or changed")
				}
			} else if ok || !reflect.DeepEqual(got, upgradeJournalPlan{}) {
				t.Fatal("accepted altered recovery history or returned a partial plan")
			}
		})
	}
}
