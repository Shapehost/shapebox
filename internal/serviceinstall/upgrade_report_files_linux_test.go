package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"golang.org/x/sys/unix"
)

func TestUpgradeFirstReportFiles(t *testing.T) {
	for _, name := range []string{
		"live stable", "live refusal", "live capability", "live rows", "live process", "live cgroup", "live digest", "live unit", "live target", "live stale",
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
	f := newFirstReportFixture(t, "stable")
	journalOK(t, exclusive(f.j.pending, f.raw, 0400))
	journalOK(t, os.Chown(f.j.pending, int(UID), int(GID)))
	head, err := f.responder.observe(t.Context())
	journalOK(t, err)
	historical := head.Proofs[0]
	var proof upgradeHistoricalProof
	if !canonicalUpgradeRecord(historical, &proof) {
		t.Fatal("invalid fixture proof")
	}
	files := firstReportForms(t, name, proof, f.s.Initial)
	if name == "changed proof" {
		proof.IntentTime = proof.IntentTime.Add(time.Nanosecond)
		historical = string(upgradeJSON(t, proof))
	}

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
		var g hostruntime.HostGeneration
		journalOK(t, decode(upgradeJSON(t, proof.Generation), &g))
		g.CgroupInode++
		g.HelperSHA256 = hash([]byte("new"))
		g.Artifacts.Helper = g.HelperSHA256
		if g.ResourceEnvelope != nil {
			g.ResourceEnvelope.NodeExecutableSHA256 = g.HelperSHA256
		}
		pin := upgradeHelperProcess{pid: 42, start: 10, digest: g.HelperSHA256, executable: interruptedStamp(st)}
		sample := runningUpgradeUnits{process: pin, nodeProcess: pin, bootID: g.BootID, cgroupDevice: g.CgroupDevice, cgroupInode: g.CgroupInode}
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
				if name == "live cgroup" {
					sample.cgroupInode++
				}
				return sample, nil
			},
			generation: func(ctx context.Context, pid int) (hostruntime.GenerationObservation, error) {
				probes++
				if pid != pin.pid || observations != 1 {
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
			if name == "live refusal" {
				return ErrRecoveryRequired
			}
			return nil
		}
		err = f.w.reviewFirstReportLocked(t.Context(), f.j.data, opt, f.s, f.prior, rows, f.s.NodeID, capability, f.responder, files, historical, &live, inspect)
		want := 0
		if name == "live stable" || name == "live refusal" {
			want = 1
		}
		if inspections != want {
			t.Fatal("inspection count", inspections)
		}
		if probes != 1 || ((name == "live stable" || name == "live process" || injected) && observations != 2) {
			t.Fatal("observation count", observations, probes)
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
