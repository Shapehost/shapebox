//go:build linux

package guestfilestream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Exit inside commit or recovery so neither session cleanup nor deferred file
// closes run. The parent checks the specific exit code and on-disk boundary.
const recoveryInterrupted = 77

type interruptionRequest struct {
	Command Command
	Commit  *Descriptor // nil selects journal recovery through Lookup
}

func TestRecoveryProcessChild(t *testing.T) {
	point := os.Getenv("GUESTFILESTREAM_TEST_STOP")
	if point == "" {
		t.Skip("subprocess only")
	}
	var req interruptionRequest
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		t.Fatal(err)
	}
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	epoch := epochB
	if req.Commit != nil {
		epoch = req.Command.AgentEpoch
	}
	e := reopen(t, root, epoch)
	setFault(t, func(step string, _ int) (int, error) {
		if step == point {
			os.Exit(recoveryInterrupted)
		}
		return -1, nil
	})
	if req.Commit != nil {
		_, err = e.Commit(t.Context(), req.Command, *req.Commit)
	} else {
		_, err = e.Lookup(t.Context(), req.Command)
	}
	t.Fatalf("did not reach %q, operation returned %v", point, err)
}

func interruptRecovery(t *testing.T, root string, req interruptionRequest, point string) {
	t.Helper()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-test.run=^TestRecoveryProcessChild$")
	cmd.Dir = root
	cmd.Env = append(cmd.Environ(), "GUESTFILESTREAM_TEST_STOP="+point)
	cmd.Stdin = bytes.NewReader(b)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != recoveryInterrupted {
		t.Fatalf("child failed to stop at %q (%v, %v)\n%s", point, err, ctx.Err(), out)
	}
}

// A process exit preserves the running kernel's view of a renamed receipt.
// This does not simulate power loss before its directory sync.
func TestRecoveryProcessInterruptedPut(t *testing.T) {
	for _, tc := range []struct {
		name, point          string
		published, committed bool
	}{
		{"before_publish", "commit:publish", false, false},
		{"before_receipt", "committed.json:create", true, false},
		{"receipt_renamed", "committed.json:dirsync", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, root := engineFixture(t)
			data := []byte("interrupted upload")
			c := engineCommand("1", data)
			d := preparedPut(t, e, c, data)
			if err := e.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			dir := journalDir(root, c.TransferID)
			payload := filepath.Join(dir, "payload")
			target := filepath.Join(root, "workspace", c.Name)
			staged, err := os.Lstat(payload)
			if err != nil {
				t.Fatal(err)
			}
			interruptRecovery(t, root, interruptionRequest{Command: c, Commit: &d}, tc.point)
			checkPayload := func() {
				t.Helper()
				present, absent := payload, target
				if tc.published {
					present, absent = target, payload
				}
				if got, err := os.Lstat(present); err != nil || !os.SameFile(staged, got) {
					t.Fatal("original payload inode missing", err)
				}
				if got, err := os.ReadFile(present); err != nil || !bytes.Equal(got, data) {
					t.Fatal("payload bytes changed", err)
				}
				if _, err := os.Lstat(absent); !os.IsNotExist(err) {
					t.Fatal("unexpected second payload", err)
				}
			}
			checkPayload()
			before := tree(t, dir)
			_, hasReceipt := before["committed.json"]
			if before["commit.json"] == "" || hasReceipt != tc.committed {
				t.Fatal("unexpected commit boundary", names(t, dir))
			}
			after := reopen(t, root, epochB)
			status, err := after.Lookup(t.Context(), c)
			if err != nil || !status.ValidFor(c) || status.Descriptor == nil || *status.Descriptor != d {
				t.Fatal("invalid recovered descriptor", err)
			}
			if tc.committed {
				var record diskRecord
				if err := json.Unmarshal([]byte(before["committed.json"]), &record); err != nil ||
					record.Receipt == nil || status.Receipt == nil || *record.Receipt != *status.Receipt {
					t.Fatal("lookup did not return the recorded receipt", err)
				}
			}
			for range 2 {
				got, err := after.Commit(t.Context(), c, d)
				if tc.committed {
					if err != nil || status.State != "committed" || status.Receipt == nil || got != *status.Receipt {
						t.Fatal("missing exact receipt replay", err)
					}
				} else if !errors.Is(err, ErrUncertain) || got != (Receipt{}) || status.State != "uncertain" {
					t.Fatal("ambiguous commit was resolved", err)
				}
			}
			next := commandAt("2", "next.bin", epochB, []byte("next"))
			if tc.published {
				nd := preparedPut(t, after, next, []byte("next"))
				if _, err := after.Commit(t.Context(), next, nd); err != nil {
					t.Fatal("unrelated upload blocked", err)
				}
			} else if _, err := after.Prepare(t.Context(), next); !errors.Is(err, ErrCapacity) {
				t.Fatal("staged upload lost its allowance", err)
			}
			checkPayload()
			if !reflect.DeepEqual(before, tree(t, dir)) {
				t.Fatal("replay changed the original transfer journal")
			}
		})
	}
}

func TestRecoveryProcessInterruptedTornCommit(t *testing.T) {
	const torn = `{"command":`
	base := quarantineName(RecoveryTornRecord, "commit.json", fmt.Sprintf("%x", sha256.Sum256([]byte(torn))))
	for _, published := range []bool{false, true} {
		for _, point := range []string{base + ".json:rename", "quarantine:move"} {
			t.Run(fmt.Sprintf("published=%t/%s", published, point), func(t *testing.T) {
				checkInterruptedCommit(t, published, point, base, torn)
			})
		}
	}
}

func checkInterruptedCommit(t *testing.T, published bool, point, base, torn string) {
	e, root := engineFixture(t)
	data := []byte("process interruption")
	c := engineCommand("1", data)
	d := preparedPut(t, e, c, data)
	if published {
		setFault(t, func(s string, _ int) (int, error) {
			if s == "committed.json:create" {
				return -1, errStop
			}
			return -1, nil
		})
		_, err := e.Commit(t.Context(), c, d)
		fault = nil
		if !errors.Is(err, ErrUncertain) {
			t.Fatal("expected interrupted receipt", err)
		}
	}
	if err := e.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	dir := journalDir(root, c.TransferID)
	if err := os.WriteFile(filepath.Join(dir, "commit.json"), []byte(torn), 0600); err != nil {
		t.Fatal(err)
	}
	q := filepath.Join(root, QuarantineDirectory, c.TransferID)
	before := tree(t, dir)
	interruptRecovery(t, root, interruptionRequest{Command: c}, point)
	if !reflect.DeepEqual(before, tree(t, dir)) {
		t.Fatal("journal changed before quarantine move")
	}
	evidence := base + ".json"
	if point != "quarantine:move" {
		evidence += ".pending"
	}
	prior := tree(t, q)
	if len(names(t, q)) != 1 || prior[evidence] == "" {
		t.Fatal("unexpected evidence boundary", names(t, q))
	}

	epoch := strings.Repeat("c", 32)
	after := reopen(t, root, epoch)
	want := JournalDamaged
	if published {
		want = JournalInconsistent
	}
	for range 2 {
		_, err := after.Commit(t.Context(), c, d)
		var j *JournalError
		if !errors.As(err, &j) || j.Kind != want || !errors.Is(err, ErrUncertain) || IsJournalRepair(err) != published {
			t.Fatal("wrong commit refusal", err)
		}
	}
	if published {
		next := commandAt("2", "next.bin", epoch, []byte("next"))
		nd := preparedPut(t, after, next, []byte("next"))
		if _, err := after.Commit(t.Context(), next, nd); err != nil {
			t.Fatal("unrelated transfer blocked", err)
		}
	}
	delete(before, "commit.json")
	if !reflect.DeepEqual(before, tree(t, dir)) {
		t.Fatal("unexpected journal changes after recovery")
	}
	target := filepath.Join(root, "workspace", c.Name)
	if published {
		if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, data) {
			t.Fatal("published bytes changed", err)
		}
	} else if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatal("unexpected publication", err)
	}
	got := tree(t, q)
	kinds := evidenceKinds(t, root, c.TransferID)
	if len(names(t, q)) != 2 || got[base] != torn || len(kinds) != 1 || kinds[0] != RecoveryTornRecord+":commit.json" {
		t.Fatal("unexpected quarantine", names(t, q))
	}
	if point == "quarantine:move" && got[evidence] != prior[evidence] {
		t.Fatal("durable evidence replaced")
	}
}

// A name collision is definitive only after the refusal has been recorded.
// Exit in a separate process so session cleanup cannot finish the refusal.
func TestRecoveryProcessRefusedPut(t *testing.T) {
	for _, tc := range []struct {
		name, point     string
		refused, staged bool
	}{
		{"before_refusal", "refused.json:create", false, true},
		{"before_unlink", "refused:unlink", true, true},
		{"before_release", "released.json:create", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			e, root := engineFixture(t)
			data := []byte("new payload")
			c := engineCommand("1", data)
			d := preparedPut(t, e, c, data)
			target := filepath.Join(root, "workspace", c.Name)
			write(t, target, "existing data")
			original, err := os.Lstat(target)
			if err != nil {
				t.Fatal(err)
			}
			if err = e.Close(ctx); err != nil {
				t.Fatal(err)
			}
			dir := journalDir(root, c.TransferID)
			payload := filepath.Join(dir, "payload")
			interruptRecovery(t, root, interruptionRequest{Command: c, Commit: &d}, tc.point)
			before := tree(t, dir)
			if before["commit.json"] == "" || (before["refused.json"] != "") != tc.refused || before["released.json"] != "" || exists(payload) != tc.staged {
				t.Fatal("wrong interrupted refusal boundary", names(t, dir))
			}
			after := reopen(t, root, epochB)
			next := commandAt("2", "next.bin", epochB, []byte("next"))
			if !tc.refused {
				if _, err := after.Prepare(ctx, next); !errors.Is(err, ErrCapacity) {
					t.Fatal("unproved refusal lost staging hold", err)
				}
				if _, err := after.Release(ctx, c); !errors.Is(err, ErrUncertain) {
					t.Fatal("unproved refusal released", err)
				}
				if !reflect.DeepEqual(before, tree(t, dir)) {
					t.Fatal("uncertain journal changed")
				}
			} else {
				var recorded diskRecord
				if err := json.Unmarshal([]byte(before["refused.json"]), &recorded); err != nil || recorded.Receipt == nil {
					t.Fatal("no refusal receipt", err)
				}
				refusedReceipt(t, c, d, *recorded.Receipt)
				nd := preparedPut(t, after, next, []byte("next"))
				if _, err := after.Commit(ctx, next, nd); err != nil {
					t.Fatal("new upload failed", err)
				}
				for range 2 {
					status, err := after.Lookup(ctx, c)
					if err != nil || status.State != "released" || status.Receipt == nil || *status.Receipt != *recorded.Receipt || exists(payload) {
						t.Fatal("refusal did not replay exactly", err)
					}
				}
			}
			if current, err := os.Lstat(target); err != nil || !os.SameFile(original, current) {
				t.Fatal("tenant file replaced", err)
			}
			if got, err := os.ReadFile(target); err != nil || string(got) != "existing data" {
				t.Fatal("tenant contents changed", err)
			}
		})
	}
}
