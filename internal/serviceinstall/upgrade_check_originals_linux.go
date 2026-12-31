package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"reflect"
	"runtime"

	"golang.org/x/sys/unix"
)

type upgradeOriginal struct {
	dir        *os.File
	name, path string
	mode       uint32
}

// Only the original forms and their stamps are observed. Nothing is written
// and no backup directory is needed until the reviewed plan is published.
func scanUpgradeOriginals(ctx context.Context, units, config *os.File, proof upgradeHistoricalProof, initial upgradeInitialInstall, expected *upgradeFormScan) ([]upgradeOriginal, error) {
	if expected == nil || units == nil || config == nil || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	defer runtime.KeepAlive(units)
	defer runtime.KeepAlive(config)
	dirs := [2]*os.File{units, config}
	for i, dir := range dirs {
		var st unix.Stat_t
		mode := uint32(0755)
		if i == 1 {
			mode = 0700
		}
		if unix.Fstat(int(dir.Fd()), &st) != nil || st.Mode != unix.S_IFDIR|mode || st.Uid != 0 || st.Gid != 0 {
			return nil, ErrRecoveryRequired
		}
		expected.dirs[i+1] = interruptedStamp(st)
	}
	from := proof.Installed
	target, ok := upgradedPlan(from, proof.Manifest)
	if !ok {
		return nil, ErrRecoveryRequired
	}
	old, replacement, ok := upgradedPreflights(from, target, initial)
	if !ok || bytes.Equal(old, replacement) {
		return nil, ErrRecoveryRequired
	}
	var items []upgradeOriginal
	for _, unit := range installationUnits(from) {
		items = append(items, upgradeOriginal{units, unit, unitPath(unit), 0644})
	}
	items = append(items, upgradeOriginal{config, "preflight.json", configRoot + "/preflight.json", 0600})
	expected.files[1] = make(map[string]upgradeBackupFile, len(items))
	expected.stamps[1] = make(map[string]upgradeJournalStamp, len(items))
	for _, it := range items {
		want := old
		if it.dir == units {
			want, ok = InstalledFileBytes(from, it.path)
			next, exists := InstalledFileBytes(target, it.path)
			if !ok || !exists || bytes.Equal(want, next) {
				return nil, ErrRecoveryRequired
			}
		}
		body, stamp, err := readUpgradeForm(int(it.dir.Fd()), it.name, it.mode)
		if err != nil || body.body != string(want) || upgradeReviewExpired(ctx) {
			return nil, ErrRecoveryRequired
		}
		expected.files[1][it.path], expected.stamps[1][it.path] = body, stamp
	}
	for i, dir := range dirs {
		var named unix.Stat_t
		if unix.Lstat(dir.Name(), &named) != nil || interruptedStamp(named) != expected.dirs[i+1] {
			return nil, ErrRecoveryRequired
		}
	}
	if _, err := compareDerivedUpgradeFiles(from, target, old, replacement, nil, expected.files[1], expected.files[1], false); err != nil {
		return nil, ErrRecoveryRequired
	}
	return items, nil
}

func checkUpgradeOriginals(ctx context.Context, units, config *os.File, proof upgradeHistoricalProof, initial upgradeInitialInstall) error {
	var first, last upgradeFormScan
	if _, err := scanUpgradeOriginals(ctx, units, config, proof, initial, &first); err != nil {
		return ErrRecoveryRequired
	}
	if _, err := scanUpgradeOriginals(ctx, units, config, proof, initial, &last); err != nil || !reflect.DeepEqual(first, last) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}

// Binary-only transitions leave the initial configuration and original
// release intact. The forwarding configuration still names the initial
// plan digest. Current units and preflight are checked separately.
func upgradeConfigRecords(installed Plan, initial upgradeInitialInstall) (completion, error) {
	var zero completion
	if len(initial.RuntimeTrust) > maxJSON || len(initial.Plan) > maxJSON || len(initial.Completion) > maxJSON || len(initial.NodeConfig) > maxJSON || len(initial.HelperPreflight) > maxJSON || ValidatePlan(installed) != nil {
		return zero, ErrRecoveryRequired
	}
	original, err := ParsePlan([]byte(initial.Plan))
	if err != nil || installed.RuntimeTrust == nil || hash([]byte(initial.RuntimeTrust)) != installed.RuntimeTrust.SHA256 || !reflect.DeepEqual(original.RuntimeTrust, installed.RuntimeTrust) || original.NodeConfig != installed.NodeConfig || original.NodeCA != installed.NodeCA || original.ServerCA != installed.ServerCA || original.Config.Installer.DataDir != installed.Config.Installer.DataDir {
		return zero, ErrRecoveryRequired
	}
	done, err := DecodeInstallCompletion(original, []byte(initial.Completion))
	if err != nil {
		return zero, ErrRecoveryRequired
	}
	kept := done.Files[:0]
	for _, r := range done.Files {
		switch r.Path {
		case unitPath(helperUnitName), unitPath(nodeUnitName), unitPath(networkUnitName), configRoot + "/preflight.json":
			if original.Digest != installed.Digest {
				continue
			}
		}
		_, want := expectedFile(original, r.Path)
		if _, derived := TeardownSourcePin(original, r.Path); derived {
			source := initial.NodeConfig
			if r.Path == configRoot+"/preflight.json" {
				source = initial.HelperPreflight
			}
			raw, e := DeriveTeardownFile(original, r.Path, []byte(source))
			if e != nil {
				return zero, ErrRecoveryRequired
			}
			want = hash(raw)
		}
		if r.SHA256 != want {
			return zero, ErrRecoveryRequired
		}
		kept = append(kept, r)
	}
	done.Files = kept
	return done, nil
}

func checkUpgradeConfig(ctx context.Context, installed Plan, initial upgradeInitialInstall) error {
	if upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	done, err := upgradeConfigRecords(installed, initial)
	if err != nil {
		return ErrRecoveryRequired
	}
	for _, r := range done.Files {
		if upgradeReviewExpired(ctx) || verifyRecord(r, false) != nil {
			return ErrRecoveryRequired
		}
	}
	if upgradeReviewExpired(ctx) || verifyRetirementReceipt(installed, done, configRoot+"/helper.json") != nil || verifyMountTarget(done.MountTarget) != nil || verifyRecord(done.State, true) != nil || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	return nil
}
