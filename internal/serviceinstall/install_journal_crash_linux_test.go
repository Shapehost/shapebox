//go:build linux

package serviceinstall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Exercise the first two durable boundaries of Apply without installing
// services. A live writer must exclude a second owner. After process death
// the lock must be available, but a retry must not adopt a partial journal.
func TestInstallJournalProcessDeath(t *testing.T) {
	if phase := os.Getenv("SHAPEBOX_TEST_INSTALL_WRITER"); phase != "" {
		runInstallJournalWriter(t, phase)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("root-owned replay namespace fixture requires root")
	}
	for _, phase := range []string{"directory", "intent"} {
		t.Run(phase, func(t *testing.T) {
			root := rootFixture(t)
			p := fixturePlan()
			p.Config.Installer.DataDir, p.Snapshot.DataDir = root, root
			p.NodeUnit, p.HelperUnit = renderUnits(p)
			p.ProposedActions = actions(p)
			p.Digest = planHash(p)
			checkInstallJournal(t, ValidatePlan(p))
			stopInstallJournalWriter(t, p, phase)

			dir := filepath.Join(root, "service-install")
			checkInstallJournal(t, rootPath(dir, true))
			checkContents := func() {
				t.Helper()
				data, err := os.ReadDir(root)
				checkInstallJournal(t, err)
				if len(data) != 1 || data[0].Name() != "service-install" {
					t.Fatalf("unexpected DATA contents: %v", data)
				}
				entries, err := os.ReadDir(dir)
				checkInstallJournal(t, err)
				if phase == "directory" {
					if len(entries) != 0 {
						t.Fatalf("expected empty journal: %v", entries)
					}
					return
				}
				if len(entries) != 1 || entries[0].Name() != "intent.json" || !entries[0].Type().IsRegular() {
					t.Fatalf("expected only the intent: %v", entries)
				}
				body, err := os.ReadFile(filepath.Join(dir, "intent.json"))
				checkInstallJournal(t, err)
				if !bytes.Equal(body, installIntentBytes(p)) {
					t.Fatal("intent changed")
				}
			}
			checkContents()
			for attempt := 1; attempt <= 2; attempt++ {
				lock, err := lockData(root)
				checkInstallJournal(t, err)
				result, err := replay(t.Context(), p, dir, filepath.Join(root, "service-agent"))
				checkInstallJournal(t, lock.Close())
				if !errors.Is(err, ErrRecoveryRequired) || result.Status != "Incomplete" || result.Replayed || result.PlanDigest != p.Digest {
					t.Fatalf("retry %d: status %q, replayed %t, error %v", attempt, result.Status, result.Replayed, err)
				}
				checkContents()
			}
		})
	}
}

func checkInstallJournal(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func runInstallJournalWriter(t *testing.T, phase string) {
	root, err := os.Getwd()
	checkInstallJournal(t, err)
	if filepath.Dir(root) != "/root" || !strings.HasPrefix(filepath.Base(root), "service-install-test-") || (phase != "directory" && phase != "intent") {
		t.Fatal("expected disposable journal fixture")
	}
	var p Plan
	checkInstallJournal(t, json.NewDecoder(os.Stdin).Decode(&p))
	checkInstallJournal(t, ValidatePlan(p))
	if p.Config.Installer.DataDir != root {
		t.Fatal("unexpected DATA directory")
	}
	lock, err := lockData(root)
	checkInstallJournal(t, err)
	defer lock.Close()
	dir := filepath.Join(root, "service-install")
	checkInstallJournal(t, mkdirOwned(dir, 0700))
	checkInstallJournal(t, syncDir(root))
	if phase == "intent" {
		checkInstallJournal(t, exclusive(filepath.Join(dir, "intent.json"), installIntentBytes(p), 0600))
	}
	// Keep the lock held until the parent checks contention and kills us.
	_, err = os.Stdout.Write([]byte{1})
	checkInstallJournal(t, err)
	_, err = os.Stdin.Read(make([]byte, 1))
	t.Fatal("expected process termination", err)
}

func stopInstallJournalWriter(t *testing.T, p Plan, phase string) {
	t.Helper()
	exe, err := os.Executable()
	checkInstallJournal(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestInstallJournalProcessDeath$")
	cmd.Env = append(os.Environ(), "SHAPEBOX_TEST_INSTALL_WRITER="+phase)
	cmd.Dir = p.Config.Installer.DataDir
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	checkInstallJournal(t, err)
	ready, err := cmd.StdoutPipe()
	checkInstallJournal(t, err)
	checkInstallJournal(t, cmd.Start())
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	checkInstallJournal(t, json.NewEncoder(input).Encode(p))
	var signal [1]byte
	_, err = io.ReadFull(ready, signal[:])
	checkInstallJournal(t, err)
	if signal[0] != 1 {
		t.Fatal("writer failed before sync")
	}
	if lock, err := lockData(cmd.Dir); err == nil {
		lock.Close()
		t.Fatal("concurrent lock allowed")
	} else if err.Error() != "installation already running" {
		t.Fatal(err)
	}
	checkInstallJournal(t, cmd.Process.Kill())
	err = cmd.Wait()
	exit, ok := err.(*exec.ExitError)
	if !ok || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL || ctx.Err() != nil {
		t.Fatalf("unexpected writer exit: %v, context: %v", err, ctx.Err())
	}
}
