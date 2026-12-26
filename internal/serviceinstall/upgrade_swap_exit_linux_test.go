package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const swapExitChild = "SHAPEBOX_TEST_SWAP_EXIT"

type swapExitForm struct {
	path, label string
}

func swapExitForms(forwarding bool) []swapExitForm {
	forms := []swapExitForm{{unitPath(helperUnitName), "helper"}, {unitPath(nodeUnitName), "node"}}
	if forwarding {
		forms = append(forms, swapExitForm{unitPath(networkUnitName), "forwarding"})
	}
	return append(forms, swapExitForm{configRoot + "/preflight.json", "preflight"})
}

// The supervisor owns the fixture and pins the original directories. The
// writer opens its own descriptors so SIGKILL must release all three locks.
func TestUpgradeSwapProcessDeath(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned service directories")
	}
	if boundary := os.Getenv(swapExitChild); boundary != "" {
		runSwapExitWriter(t, boundary)
		return
	}
	swapExitCases(t, true)
	t.Run("unmanaged", func(t *testing.T) { swapExitCases(t, false) })
}

func swapExitCases(t *testing.T, forwarding bool) {
	forms := swapExitForms(forwarding)
	for _, direction := range []string{"swap", "restore"} {
		t.Run(direction, func(t *testing.T) {
			for i, form := range forms {
				for _, step := range []string{"written", "file_sync", "renamed"} {
					t.Run(form.label+"_"+step, func(t *testing.T) {
						renamed := step == "renamed"
						prefix := i
						if renamed {
							prefix++
						}
						killSwapWriter(t, forwarding, direction+"/"+form.label+"_"+step, prefix, !renamed)
					})
				}
			}
			for _, step := range []string{"units_sync", "config_sync"} {
				t.Run(step, func(t *testing.T) {
					killSwapWriter(t, forwarding, direction+"/"+step, len(forms), false)
				})
			}
		})
	}
}

func swapExitPins(t *testing.T, root string, create, forwarding bool) (*os.File, upgradeFormFiles) {
	t.Helper()
	pin := func(name string, mode os.FileMode) *os.File {
		path := filepath.Join(root, name)
		if create {
			journalOK(t, os.Mkdir(path, mode))
			journalOK(t, os.Chmod(path, mode))
		}
		f, err := os.Open(path)
		journalOK(t, err)
		t.Cleanup(func() { f.Close() })
		return f
	}
	return pin("DATA", 0700), upgradeFormFiles{
		units: pin("units", 0755), config: pin("config", 0700), backups: pin("backups", 0700), forwarding: forwarding,
	}
}

func killSwapWriter(t *testing.T, forwarding bool, boundary string, prefix int, staged bool) {
	t.Helper()
	root := rootFixture(t)
	data, files := swapExitPins(t, root, true, forwarding)
	forms := swapExitForms(forwarding)
	initial, next := "old ", "new "
	if strings.HasPrefix(boundary, "restore/") {
		initial, next = next, initial
	}
	for _, form := range forms {
		path := form.path
		name := filepath.Base(path)
		dir, mode := files.units, os.FileMode(0644)
		if name == "preflight.json" {
			dir, mode = files.config, 0600
		}
		journalOK(t, exclusive(filepath.Join(dir.Name(), name), []byte(initial+name), mode))
		journalOK(t, exclusive(filepath.Join(files.backups.Name(), name), []byte("old "+name), mode))
	}
	before, err := files.scan(t.Context())
	journalOK(t, err)
	exe, err := os.Executable()
	journalOK(t, err)
	ready, signal, err := os.Pipe()
	journalOK(t, err)
	defer ready.Close()
	defer signal.Close()
	block, release, err := os.Pipe()
	journalOK(t, err)
	defer block.Close()
	defer release.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestUpgradeSwapProcessDeath$")
	cmd.Dir = root
	if !forwarding {
		boundary = "unmanaged/" + boundary
	}
	cmd.Env = []string{swapExitChild + "=" + boundary}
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
	var pins []upgradeJournalStamp
	journalOK(t, json.NewDecoder(io.LimitReader(ready, 4096)).Decode(&pins))
	for _, dir := range []*os.File{data, files.units, files.config} {
		if unix.Flock(int(dir.Fd()), unix.LOCK_SH|unix.LOCK_NB) != unix.EWOULDBLOCK {
			t.Fatal("writer lacks exclusive lock", dir.Name())
		}
	}
	journalOK(t, cmd.Process.Kill())
	err = cmd.Wait()
	if exit, ok := err.(*exec.ExitError); !ok || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL || ctx.Err() != nil {
		t.Fatalf("unexpected writer exit: %v, context %v", err, ctx.Err())
	}
	journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	roots, err := lockUpgradeServiceRoots(data, files.units, files.config, files.units.Name(), files.config.Name())
	journalOK(t, err)
	defer roots.close()
	after, err := files.scan(t.Context())
	journalOK(t, err)
	if before.dirs[0] != after.dirs[0] || !maps.Equal(before.stamps[0], after.stamps[0]) || !maps.Equal(before.files[0], after.files[0]) {
		t.Fatal("original backups changed")
	}
	want := map[*os.File][]string{
		data: nil, files.units: {helperUnitName, nodeUnitName}, files.config: {"preflight.json"},
		files.backups: {helperUnitName, nodeUnitName, "preflight.json"},
	}
	if forwarding {
		want[files.units] = append(want[files.units], networkUnitName)
		want[files.backups] = append(want[files.backups], networkUnitName)
	}
	if staged {
		path := forms[prefix].path
		dir := files.units
		if filepath.Dir(path) == configRoot {
			dir = files.config
		}
		name := filepath.Base(path) + ".upgrade-" + hash([]byte("swap"))
		want[dir] = append(want[dir], name)
		file, pin, err := readUpgradeForm(int(dir.Fd()), name, before.files[1][path].mode)
		journalOK(t, err)
		if len(pins) != prefix+1 || pin != pins[prefix] || file.body != next+filepath.Base(path) {
			t.Fatal("wrong staged file", path)
		}
	} else if len(pins) != prefix {
		t.Fatal("wrong replacement count", len(pins))
	}
	for dir, names := range want {
		slices.Sort(names)
		got, err := journalNames(dir, len(names))
		journalOK(t, err)
		if !slices.Equal(names, got) {
			t.Fatal("unexpected residue", dir.Name(), got)
		}
	}
	for i, form := range forms {
		path := form.path
		pin := after.stamps[1][path]
		if i < prefix {
			if pin.Dev != pins[i].Dev || pin.Ino != pins[i].Ino || after.files[1][path].body != next+filepath.Base(path) {
				t.Fatal("wrong renamed file", path)
			}
		} else if pin != before.stamps[1][path] || after.files[1][path] != before.files[1][path] {
			t.Fatal("untouched live suffix changed", path)
		}
	}
}

func runSwapExitWriter(t *testing.T, boundary string) {
	ready, wait := os.NewFile(3, "ready"), os.NewFile(4, "wait")
	for _, pipe := range []*os.File{ready, wait} {
		info, err := pipe.Stat()
		journalOK(t, err)
		if info.Mode()&os.ModeNamedPipe == 0 {
			t.Fatal("expected supervisor pipes")
		}
		defer pipe.Close()
	}
	boundary, unmanaged := strings.CutPrefix(boundary, "unmanaged/")
	forms := swapExitForms(!unmanaged)
	direction, step, _ := strings.Cut(boundary, "/")
	root, err := os.Getwd()
	journalOK(t, err)
	if filepath.Dir(root) != "/root" || !strings.HasPrefix(filepath.Base(root), "service-install-test-") {
		t.Fatal("expected supervisor fixture")
	}
	data, files := swapExitPins(t, root, false, !unmanaged)
	journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	roots, err := lockUpgradeServiceRoots(data, files.units, files.config, files.units.Name(), files.config.Name())
	journalOK(t, err)
	defer roots.close()
	before, err := files.scan(t.Context())
	journalOK(t, err)
	digest := hash([]byte("swap"))
	replacements := maps.Clone(before.files[1])
	var order []string
	for _, form := range forms {
		path := form.path
		name, dir := filepath.Base(path), files.units
		if name == "preflight.json" {
			dir = files.config
		}
		order = append(order, filepath.Join(dir.Name(), name+".upgrade-"+digest))
		replacements[path] = upgradeBackupFile{body: "new " + name, mode: before.files[1][path].mode}
	}
	order = append(order, files.units.Name(), files.config.Name())
	var pins []upgradeJournalStamp
	pause := func(at string) {
		if step != at {
			return
		}
		if !roots.intact() {
			t.Fatal("lost service ownership")
		}
		journalOK(t, json.NewEncoder(ready).Encode(pins))
		var b [1]byte
		_, err := wait.Read(b[:])
		t.Fatalf("supervisor released writer at %s (%v)", boundary, err)
	}
	// The production authority check runs both before and after each rename.
	// Observe the staged name disappearing instead of counting callbacks.
	renamed := 0
	check := func(context.Context) error {
		if renamed < len(pins) {
			if _, err := os.Lstat(order[renamed]); os.IsNotExist(err) {
				pause(forms[renamed].label + "_renamed")
				renamed++
			} else {
				journalOK(t, err)
			}
		}
		return nil
	}
	syncs := 0
	syncFile := func(f *os.File) error {
		i := syncs
		if i >= len(order) || f.Name() != order[i] || renamed != len(pins) {
			t.Fatal("unexpected replacement order", i, f.Name())
		}
		syncs++
		if i < len(forms) {
			var st unix.Stat_t
			journalOK(t, unix.Fstat(int(f.Fd()), &st))
			pins = append(pins, interruptedStamp(st))
			pause(forms[i].label + "_written")
			journalOK(t, f.Sync())
			pause(forms[i].label + "_file_sync")
		} else {
			journalOK(t, f.Sync())
			pause(filepath.Base(f.Name()) + "_sync")
		}
		return nil
	}
	if direction == "restore" {
		_, err = restoreUpgradeFiles(t.Context(), roots, files, before, digest, check, syncFile)
	} else {
		_, err = swapUpgradeFiles(t.Context(), roots, files, before, replacements, digest, check, syncFile)
	}
	t.Fatalf("replacement returned before process death (%v)", err)
}
