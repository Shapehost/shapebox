//go:build linux || darwin

package serviceinstall

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"
)

// The child gets only a disposable selector directory and synthetic digests.
// Exit without returning through advance, including its deferred lock release.
func TestRollbackPinWriter(t *testing.T) {
	boundary := os.Getenv("SHAPEBOX_TEST_PIN_EXIT")
	if boundary == "" {
		t.Skip("child of the rollback promotion test")
	}
	dir := os.NewFile(3, "selector")
	parent, err := dir.Stat()
	if err != nil || !parent.IsDir() {
		t.Fatal("missing selector directory")
	}
	pins := inventoryPins{dir: dir, anchor: os.Getenv("TEST_ANCHOR")}
	steps := []string{"0001.pin", "inventory", "0002.pin", "inventory"}
	pins.syncFile = func(f *os.File) error {
		if len(steps) == 0 || f.Name() != steps[0] {
			t.Fatal("unexpected pin sync order")
		}
		if f.Name() == "inventory" {
			info, err := f.Stat()
			if err != nil || !os.SameFile(parent, info) {
				t.Fatal("wrong selector directory")
			}
		}
		steps = steps[1:]
		if len(steps) == 1 && boundary == "written" {
			os.Exit(74)
		}
		if err := f.Sync(); err != nil {
			t.Fatal(err)
		}
		if len(steps) == 1 && boundary == "file_sync" {
			os.Exit(75)
		}
		if len(steps) == 0 && boundary == "directory_sync" {
			os.Exit(76)
		}
		return nil
	}
	err = pins.advance(t.Context(), os.Getenv("TEST_FROM"), os.Getenv("TEST_TO"))
	t.Fatal("pin writer returned before exit", err)
}

func exitDuringPinAdvance(t *testing.T, parent context.Context, pins inventoryPins, from, to, boundary string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestRollbackPinWriter$")
	cmd.ExtraFiles = []*os.File{pins.dir}
	cmd.Env = []string{"SHAPEBOX_TEST_PIN_EXIT=" + boundary, "TEST_ANCHOR=" + pins.anchor, "TEST_FROM=" + from, "TEST_TO=" + to}
	output, err := cmd.CombinedOutput()
	exit, ok := err.(*exec.ExitError)
	want, known := map[string]int{"written": 74, "file_sync": 75, "directory_sync": 76}[boundary]
	if !known || !ok || exit.ExitCode() != want || ctx.Err() != nil || len(output) != 0 {
		t.Fatal("pin writer missed silent exit", boundary, err)
	}
}

func checkPromotionRow(t *testing.T, pins inventoryPins, previous, next string) retirementStamp {
	t.Helper()
	stamp, err := privateEntryNamed(pins.dir, "0002.pin", false, 128)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(pins.dir.Name() + "/0002.pin")
	if err != nil || string(raw) != previous+next {
		t.Fatal("wrong promotion record", err)
	}
	return stamp
}
