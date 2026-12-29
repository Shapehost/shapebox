package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func TestUpgradeFirstReportFiles(t *testing.T) {
	for _, name := range []string{
		"live stable", "live compact", "live receipt inode", "live receipt generation", "live refusal", "live capability", "live rows", "live process", "live invocation", "live start", "live cgroup", "live digest", "live unit", "live target", "live stale",
		"live inspect process", "live inspect receipt", "live inspect target", "live inspect unit",
		"live inspect generation", "live inspect late restart",
		"stable", "bad backup", "old live unit", "bad preflight", "bad target", "changed proof",
		"early old replacement", "late target replacement", "late backup replacement",
		"late unit replacement", "late preflight rewrite",
	} {
		t.Run(name, func(t *testing.T) { checkFirstReportFiles(t, name) })
	}
}

func firstReportForms(t *testing.T, name string, proof upgradeHistoricalProof, initial upgradeInitialInstall) upgradeFormFiles {
	t.Helper()
	from := proof.Installed
	to, ok := upgradedPlan(from, proof.Manifest)
	if !ok {
		t.Fatal("invalid target plan")
	}
	old, next, ok := upgradedPreflights(from, to, initial)
	if !ok {
		t.Fatal("invalid preflights")
	}
	const preflight = configRoot + "/preflight.json"
	backups := map[string]upgradeBackupFile{preflight: {body: string(old), mode: 0600}}
	live := map[string]upgradeBackupFile{preflight: {body: string(next), mode: 0600}}
	for _, unit := range installationUnits(from) {
		path := unitPath(unit)
		before, oldOK := InstalledFileBytes(from, path)
		after, newOK := InstalledFileBytes(to, path)
		if !oldOK || !newOK {
			t.Fatal("missing unit", path)
		}
		backups[path] = upgradeBackupFile{body: string(before), mode: 0644}
		live[path] = upgradeBackupFile{body: string(after), mode: 0644}
	}
	helper := unitPath(helperUnitName)
	switch name {
	case "bad backup":
		backups[helper] = live[helper]
	case "old live unit":
		live[helper] = backups[helper]
	case "bad preflight":
		live[preflight] = backups[preflight]
	}
	files := pinnedUpgradeFormFixture(t, backups, live)
	files.forwarding = from.Forwarding != nil
	return *files
}

func checkFirstReportFiles(t *testing.T, name string) {
	t.Setenv("TMPDIR", rootFixture(t))
	opt := upgradeFixtureOpt(t)
	agent := func(body string) string {
		return filepath.Join(opt.Name(), filepath.Base(releaseRoot), "releases", hash([]byte(body)), "node-agent")
	}
	for _, body := range []string{"old", "new"} {
		path := agent(body)
		upgradeFixtureReleaseDir(t, filepath.Dir(path))
		if name == "bad target" && body == "new" {
			body = "bad"
		}
		journalOK(t, exclusive(path, []byte(body), 0555))
	}

	var files upgradeFormFiles
	var g hostruntime.HostGeneration
	f := firstReportWithReceipt(t, "stable", func(source *upgradeFixture, r *upgradeJournalReceipt) {
		proof := upgradeHistoricalProof{source.e, source.now}
		files = firstReportForms(t, name, proof, source.initial)
		if !strings.HasPrefix(name, "live ") {
			return
		}

		journalOK(t, decode(upgradeJSON(t, proof.Generation), &g))
		g.CgroupInode++
		g.HelperSHA256 = hash([]byte("new"))
		g.Artifacts.Helper = g.HelperSHA256
		if g.ResourceEnvelope != nil {
			g.ResourceEnvelope.NodeExecutableSHA256 = g.HelperSHA256
		}

		if name == "live compact" {
			return
		}
		scan, err := files.scan(t.Context())
		journalOK(t, err)
		c := &upgradegrant.Completion{Version: 1, Class: "ii", Ready: "not_claimed",
			FromManifestSHA256: source.initial.ManifestSHA256, ToManifestSHA256: source.b.ManifestSHA256,
			FromGenerationSHA256: source.b.GenerationSHA256, ToGenerationSHA256: g.SHA256()}
		for i := range r.Stages {
			c.StageTimes = append(c.StageTimes, source.now.Add(time.Duration(i)*time.Second))
		}
		for path, body := range scan.files[1] {
			st := scan.stamps[1][path]
			c.Files = append(c.Files, upgradegrant.ReceiptFile{Path: path, SHA256: hash([]byte(body.body)), Device: st.Dev, Inode: st.Ino, Mode: body.mode})
		}
		slices.SortFunc(c.Files, func(a, b upgradegrant.ReceiptFile) int { return strings.Compare(a.Path, b.Path) })
		var st unix.Stat_t
		journalOK(t, unix.Stat(agent("new"), &st))
		c.Files = append(c.Files, upgradegrant.ReceiptFile{Path: releaseRoot + "/releases/" + g.HelperSHA256 + "/node-agent", SHA256: g.HelperSHA256, Device: uint64(st.Dev), Inode: st.Ino, Mode: 0555})
		if name == "live receipt inode" {
			c.Files[0].Inode += 1000000
		}
		if name == "live receipt generation" {
			c.ToGenerationSHA256 = hash([]byte("another generation"))
		}
		r.Completion = c
		if !r.ValidCompletion() {
			t.Fatal("invalid fixture completion")
		}
	})

	journalOK(t, exclusive(f.j.pending, f.raw, 0400))
	journalOK(t, os.Chown(f.j.pending, int(UID), int(GID)))
	head, err := f.responder.observe(t.Context())
	journalOK(t, err)
	historical := head.Proofs[0]
	var proof upgradeHistoricalProof
	if !canonicalUpgradeRecord(historical, &proof) {
		t.Fatal("invalid fixture proof")
	}

	if name == "changed proof" {
		proof.IntentTime = proof.IntentTime.Add(time.Nanosecond)
		historical = string(upgradeJSON(t, proof))
	}

	// Preserve the bytes and mode so only file identity changes.
	injected := false
	replace := func(path string, mode os.FileMode) {
		t.Helper()
		raw, err := os.ReadFile(path)
		journalOK(t, err)
		journalOK(t, exclusive(path+".new", raw, mode))
		journalOK(t, os.Rename(path+".new", path))
		injected = true
	}
	fetch, calls := f.w.Fetch, 0
	f.w.Fetch = func(ctx context.Context, n, i string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
		calls++
		for _, root := range []*os.File{f.j.data, files.units, files.config} {
			probe, err := os.Open(root.Name())
			journalOK(t, err)
			err = unix.Flock(int(probe.Fd()), unix.LOCK_SH|unix.LOCK_NB)
			journalOK(t, probe.Close())
			if err != unix.EWOULDBLOCK {
				t.Fatalf("expected exclusive lock on %s, shared lock returned %v", root.Name(), err)
			}
		}
		if calls == 1 && name == "early old replacement" {
			replace(agent("old"), 0555)
		}
		if calls == 2 {
			switch name {
			case "late target replacement":
				replace(agent("new"), 0555)
			case "late backup replacement":
				replace(filepath.Join(files.backups.Name(), helperUnitName), 0644)
			case "late unit replacement":
				replace(filepath.Join(files.units.Name(), helperUnitName), 0644)
			case "late preflight rewrite":
				journalOK(t, os.WriteFile(filepath.Join(files.config.Name(), "preflight.json"), []byte("bad"), 0600))
				injected = true
			}
		}
		return fetch(ctx, n, i, nonce)
	}
	if strings.HasPrefix(name, "live ") {
		var st unix.Stat_t
		journalOK(t, unix.Stat(agent("new"), &st))
		pin := upgradeHelperProcess{pid: 42, start: 10, digest: g.HelperSHA256, executable: interruptedStamp(st)}
		sample := runningUpgradeUnits{process: pin, nodeProcess: pin, bootID: g.BootID, cgroupDevice: g.CgroupDevice, cgroupInode: g.CgroupInode}
		sample.node.invocation, sample.node.started, sample.node.changed = strings.Repeat("a", 32), 10, 20
		sample.nodeProcess.pid++
		sample.helper.MainPID, sample.node.MainPID = pin.pid, sample.nodeProcess.pid
		observations, probes := 0, 0
		rows := []string{f.row}
		capability := bytes.Clone(f.raw)
		live := runningReportReview{
			observe: func(ctx context.Context, installed Plan, digest string) (runningUpgradeUnits, error) {
				if calls != 2 || installed.Agent.SHA256 != digest || digest != pin.digest {
					t.Fatal("observation without authenticated target")
				}
				observations++
				if name == "live process" && observations == 2 {
					sample.nodeProcess.start++
				}
				if observations == 2 {
					switch name {
					case "live invocation":
						sample.node.invocation = strings.Repeat("b", 32)
					case "live start":
						sample.node.started++
					}
				}
				if name == "live cgroup" {
					sample.cgroupInode++
				}
				return sample, nil
			},
			generation: func(ctx context.Context, pid int) (hostruntime.GenerationObservation, error) {
				probes++
				if pid != pin.pid || probes > 2 || observations != 2*probes-1 {
					t.Fatal("wrong helper or observation order")
				}
				switch name {
				case "live capability":
					capability[0] ^= 1
				case "live rows":
					rows[0] += " "
				case "live unit":
					replace(filepath.Join(files.units.Name(), helperUnitName), 0644)
				case "live target":
					replace(agent("new"), 0555)
				case "live stale":
					g.WorkspaceInode++
				case "live inspect late restart":
					if probes == 2 {
						sample.nodeProcess.start++
					}
				}
				out := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()}
				if name == "live digest" {
					out.SHA256 = proof.Generation.SHA256()
				}
				return out, nil
			},
		}
		inspections := 0
		inspect := func(step context.Context, got runningReportEvidence) error {
			inspections++
			deadline, ok := step.Deadline()
			report, err := parseUpgradeReport(f.raw)
			journalOK(t, err)
			if !ok || step.Err() != nil || time.Until(deadline) > 30*time.Second || observations != 2 || probes != 1 ||
				got.node != f.s.NodeID || got.capabilitySHA256 != hash(f.raw) || got.generation != g.SHA256() ||
				got.sourceGeneration != proof.Generation.SHA256() || got.intentTime != proof.IntentTime || got.grantID == "" ||
				got.issuer.Report != report || got.issuer.Head.Count != 1 || got.issuer.Sequence != 1 || got.issuer.CanonicalBytes != len(f.row) ||
				got.issuer.InstallSHA256 != hash([]byte(f.s.Initial.Completion)) || got.fromReceipt != got.issuer.InstallSHA256 ||
				hash([]byte(got.issuer.Envelope)) != report.Authorization || hash([]byte(got.issuer.Receipt)) != report.Receipt {
				t.Fatal("wrong locked projection")
			}
			for _, root := range []*os.File{f.j.data, files.units, files.config} {
				probe, err := os.Open(root.Name())
				journalOK(t, err)
				err = unix.Flock(int(probe.Fd()), unix.LOCK_SH|unix.LOCK_NB)
				journalOK(t, probe.Close())
				if err != unix.EWOULDBLOCK {
					t.Fatal("projection after lock release")
				}
			}
			switch name {
			case "live refusal":
				return ErrRecoveryRequired
			case "live inspect process":
				sample.nodeProcess.start++
			case "live inspect generation":
				g.WorkspaceInode++
			case "live inspect receipt":
				replace(filepath.Join(f.dir, "receipt.json"), 0600)
			case "live inspect target":
				replace(agent("new"), 0555)
			case "live inspect unit":
				replace(filepath.Join(files.units.Name(), helperUnitName), 0644)
			}
			return nil
		}
		err = f.w.reviewFirstReportLocked(t.Context(), f.j.data, opt, f.s, f.prior, rows, f.s.NodeID, capability, f.responder, files, historical, &live, inspect)
		want := 0
		if name == "live stable" || name == "live refusal" || strings.HasPrefix(name, "live inspect ") {
			want = 1
		}
		if inspections != want {
			t.Fatal("inspection count", inspections)
		}
		wantObservations, wantProbes := 2, 1
		switch name {
		case "live stable", "live inspect late restart":
			wantObservations, wantProbes = 4, 2
		case "live inspect generation", "live inspect receipt", "live inspect target":
			wantObservations, wantProbes = 3, 2
		case "live inspect process":
			wantObservations = 3
		case "live inspect unit":
			// Renaming the unit changes the locked directory stamp. Refuse
			// at the callback boundary before querying the helper again.
			if !injected {
				t.Fatal("unit replacement never exercised")
			}
		case "live cgroup", "live digest", "live stale":
			wantObservations = 1
		}
		if observations != wantObservations || probes != wantProbes {
			t.Fatalf("observations/probes = %d/%d, want %d/%d", observations, probes, wantObservations, wantProbes)
		}
	} else {
		err = f.w.compareFirstReportFilesLocked(t.Context(), f.j.data, opt, f.s, f.prior, []string{f.row}, f.s.NodeID, f.raw, f.responder, files, historical)
	}
	if name == "stable" || name == "live stable" {
		journalOK(t, err)
	} else if err != ErrRecoveryRequired {
		t.Fatalf("expected recovery, got %v", err)
	}
	late := strings.HasPrefix(name, "late ")
	if (late || strings.HasPrefix(name, "early ")) && !injected {
		t.Fatal("replacement never exercised")
	}
	if (name == "stable" || late) && calls != 2 {
		t.Fatal("issuer calls", calls)
	}
	raw, err := os.ReadFile(f.j.pending)
	journalOK(t, err)
	if !bytes.Equal(raw, f.raw) {
		t.Fatal("pending report changed")
	}
	_, err = lockedUpgradeDataStamp(f.j.data)
	journalOK(t, err)
	for _, root := range []*os.File{files.units, files.config} {
		lock, err := lockData(root.Name())
		journalOK(t, err)
		journalOK(t, lock.Close())
	}
}
