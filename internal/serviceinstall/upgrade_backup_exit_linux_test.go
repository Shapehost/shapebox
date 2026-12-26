package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/release"
	"golang.org/x/sys/unix"
)

const backupExitChild = "SHAPEBOX_TEST_BACKUP_EXIT"

type backupExitInput struct {
	Initial  upgradeInitialInstall
	Manifest release.Manifest
}

type backupExitFile struct{ label, name string }

func backupExitOrder(managed bool) []backupExitFile {
	var order []backupExitFile
	if managed {
		order = append(order, backupExitFile{"forwarding", networkUnitName})
	}
	return append(order, backupExitFile{"helper", helperUnitName}, backupExitFile{"node", nodeUnitName},
		backupExitFile{"preflight", "preflight.json"})
}

func TestUpgradeBackupProcessDeath(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned service files")
	}
	if boundary := os.Getenv(backupExitChild); boundary != "" {
		runBackupExitWriter(t, boundary)
		return
	}
	for _, layout := range []string{"managed", "unmanaged"} {
		t.Run(layout, func(t *testing.T) {
			f, catalog := archivedUpgradeFixture(t)
			p := f.e.Installed
			if layout == "managed" {
				p.Config.ManagedIPv4Forwarding = true
				p.Forwarding = &ForwardingPlan{Before: forwardingFixture()}
				p = SealPlan(p)
				f.e.Installed = p
				f.b.FromPlanSHA256 = p.Digest
				initialUpgradeFixture(t, f, catalog)
			}
			order := backupExitOrder(layout == "managed")
			for i, file := range order {
				for _, step := range []string{"written", "file_sync"} {
					boundary := file.label + "_" + step
					t.Run(boundary, func(t *testing.T) {
						killBackupWriter(t, f, boundary, order[:i+1])
					})
				}
			}
			t.Run("dir_sync", func(t *testing.T) {
				killBackupWriter(t, f, "dir_sync", order)
			})
		})
	}
}

func backupExitLocks(t *testing.T, data *os.File, files upgradeFormFiles) func(context.Context) error {
	t.Helper()
	journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	roots, err := lockUpgradeServiceRoots(data, files.units, files.config, files.units.Name(), files.config.Name())
	journalOK(t, err)
	t.Cleanup(roots.close)
	return func(context.Context) error {
		if !roots.intact() {
			return ErrRecoveryRequired
		}
		return nil
	}
}

func killBackupWriter(t *testing.T, f *upgradeFixture, boundary string, prefix []backupExitFile) {
	t.Helper()
	root := rootFixture(t)
	p := f.e.Installed
	data, files := swapExitPins(t, root, true, p.Forwarding != nil)
	for _, name := range installationUnits(p) {
		raw, ok := InstalledFileBytes(p, unitPath(name))
		if !ok {
			t.Fatal("missing original unit", name)
		}
		journalOK(t, exclusive(filepath.Join(files.units.Name(), name), raw, 0644))
	}
	preflight, err := DeriveTeardownFile(p, configRoot+"/preflight.json", []byte(f.initial.HelperPreflight))
	journalOK(t, err)
	journalOK(t, exclusive(filepath.Join(files.config.Name(), "preflight.json"), preflight, 0600))
	proof := upgradeHistoricalProof{f.e, f.now}
	var before upgradeFormScan
	_, err = scanUpgradeOriginals(t.Context(), files.units, files.config, proof, f.initial, &before)
	journalOK(t, err)

	exe, err := os.Executable()
	journalOK(t, err)
	ready, signal, err := os.Pipe()
	journalOK(t, err)
	defer ready.Close()
	defer signal.Close()
	block, releaseWriter, err := os.Pipe()
	journalOK(t, err)
	defer block.Close()
	defer releaseWriter.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestUpgradeBackupProcessDeath$")
	cmd.Dir = root
	cmd.Env = []string{backupExitChild + "=" + boundary}
	cmd.Stdin = bytes.NewReader(upgradeJSON(t, backupExitInput{f.initial, f.e.Manifest}))
	cmd.ExtraFiles = []*os.File{signal, block}
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	journalOK(t, cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
		if t.Failed() {
			t.Log(output.String())
		}
	}()
	journalOK(t, signal.Close())
	journalOK(t, block.Close())
	var stamps []upgradeJournalStamp
	journalOK(t, json.NewDecoder(io.LimitReader(ready, 4096)).Decode(&stamps))
	if len(stamps) != len(prefix) {
		t.Fatal("wrong number of backups", len(stamps))
	}
	for _, dir := range []*os.File{data, files.units, files.config} {
		if unix.Flock(int(dir.Fd()), unix.LOCK_SH|unix.LOCK_NB) != unix.EWOULDBLOCK {
			t.Fatal("writer lacks exclusive lock", dir.Name())
		}
	}
	var backup unix.Stat_t
	journalOK(t, unix.Fstat(int(files.backups.Fd()), &backup))
	journalOK(t, cmd.Process.Kill())
	err = cmd.Wait()
	if exit, ok := err.(*exec.ExitError); !ok || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL || ctx.Err() != nil {
		t.Fatalf("unexpected writer exit: %v, context %v", err, ctx.Err())
	}
	check := backupExitLocks(t, data, files)
	verify := func() {
		t.Helper()
		journalOK(t, check(t.Context()))
		var after upgradeFormScan
		_, err := scanUpgradeOriginals(t.Context(), files.units, files.config, proof, f.initial, &after)
		journalOK(t, err)
		if !reflect.DeepEqual(before, after) {
			t.Fatal("live service files changed")
		}
		var named unix.Stat_t
		journalOK(t, unix.Lstat(files.backups.Name(), &named))
		if interruptedStamp(named) != interruptedStamp(backup) {
			t.Fatal("backup directory changed after writer stopped")
		}
		entries, err := os.ReadDir(files.backups.Name())
		journalOK(t, err)
		var names []string
		for i, it := range prefix {
			names = append(names, it.name)
			path := unitPath(it.name)
			if it.name == "preflight.json" {
				path = configRoot + "/preflight.json"
			}
			want := before.files[1][path]
			body, stamp, err := readUpgradeForm(int(files.backups.Fd()), it.name, want.mode)
			journalOK(t, err)
			if body != want || stamp != stamps[i] {
				t.Fatal("backup differs from original or changed after interruption", it.name)
			}
		}
		slices.Sort(names)
		if len(entries) != len(names) {
			t.Fatal("unexpected backup inventory size", len(entries))
		}
		for i, entry := range entries {
			if entry.Name() != names[i] {
				t.Fatal("unexpected backup", entry.Name())
			}
		}
	}
	verify()
	// Even a fully synced directory belongs to the interrupted attempt.
	retry, err := publishUpgradeBackups(t.Context(), files, proof, f.initial, check, func(*os.File) error {
		t.Fatal("retried publication reached a sync")
		return nil
	})
	if err != ErrRecoveryRequired || !reflect.DeepEqual(retry, upgradeFormScan{}) {
		t.Fatal("adopted interrupted backup publication", err)
	}
	verify()
}

func runBackupExitWriter(t *testing.T, boundary string) {
	ready, wait := os.NewFile(3, "ready"), os.NewFile(4, "wait")
	for _, pipe := range []*os.File{ready, wait} {
		info, err := pipe.Stat()
		journalOK(t, err)
		if info.Mode()&os.ModeNamedPipe == 0 {
			t.Fatal("expected supervisor pipes")
		}
		defer pipe.Close()
	}
	root, err := os.Getwd()
	journalOK(t, err)
	if filepath.Dir(root) != "/root" || !strings.HasPrefix(filepath.Base(root), "service-install-test-") {
		t.Fatal("expected supervisor fixture")
	}
	var input backupExitInput
	journalOK(t, json.NewDecoder(io.LimitReader(os.Stdin, 8<<20)).Decode(&input))
	var proof upgradeHistoricalProof
	proof.Manifest = input.Manifest
	proof.Installed, err = ParsePlan([]byte(input.Initial.Plan))
	journalOK(t, err)
	data, files := swapExitPins(t, root, false, proof.Installed.Forwarding != nil)
	check := backupExitLocks(t, data, files)
	order := backupExitOrder(files.forwarding)
	var stamps []upgradeJournalStamp
	pause := func(at string) {
		if at != boundary {
			return
		}
		journalOK(t, check(t.Context()))
		journalOK(t, json.NewEncoder(ready).Encode(stamps))
		var b [1]byte
		_, err := wait.Read(b[:])
		t.Fatalf("supervisor released writer at %s (%v)", boundary, err)
	}
	syncFile := func(file *os.File) error {
		i := len(stamps)
		if i == len(order) {
			if file != files.backups {
				t.Fatal("expected final backup directory sync")
			}
			journalOK(t, file.Sync())
			pause("dir_sync")
			t.Fatal("missed backup interruption", boundary)
		}
		it := order[i]
		if file.Name() != filepath.Join(files.backups.Name(), it.name) {
			t.Fatal("wrong backup publication order", file.Name())
		}
		var st unix.Stat_t
		journalOK(t, unix.Fstat(int(file.Fd()), &st))
		stamps = append(stamps, interruptedStamp(st))
		pause(it.label + "_written")
		journalOK(t, file.Sync())
		pause(it.label + "_file_sync")
		return nil
	}
	_, err = publishUpgradeBackups(t.Context(), files, proof, input.Initial, check, syncFile)
	t.Fatalf("publication returned before process death (%v)", err)
}
