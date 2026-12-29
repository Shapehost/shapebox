//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestCheckpointCleanupDiagnosis(t *testing.T) {
	t.Run("active_exit", func(t *testing.T) {
		m, c, g := deadResumeFixture(t)
		if !g.active || !checkpointCleanupAuthorityMatches(c, profileHash(m.p), g) {
			t.Fatal("expected recoverable active resume")
		}
		inventoryJSON(t, m.p.Workspace, "checkpoint-deletions/"+cleanupHoldName, struct{}{})
		before := strictDamageTree(t, m.p.Workspace)
		forbidden := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
			t.Fatal("started exit recovery under hold")
			return nil
		}
		if err := m.recoverCheckpointExit(t.Context(), c, g, forbidden, forbidden); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("held active exit", err)
		}
		if !slices.Equal(before, strictDamageTree(t, m.p.Workspace)) {
			t.Fatal("mutated held active resume")
		}
	})

	for _, kind := range []string{"before", "intent", "journal", "manifest", "alias", "retired_alias", "claim", "wrong_intent", "wrong_pin", "wrong_exit", "busy", "canceled", "lost_reply", "process_loss", "report_loss", "held_intent", "corrupt_hold", "duplicate_hold", "occupied_hold", "granted", "wire", "wire_corrupt", "wrong_challenge", "duplicate_reply", "changed_hold"} {
		t.Run(kind, func(t *testing.T) {
			q, s, r, _, _ := inventoryCheckpointFixtureClaim(t, nil, false, kind == "claim")
			root := q.FleetProfile.Workspace
			f := &PersistentFleet{ctx: context.Background(), p: q.FleetProfile, dir: filepath.Join(root, "fleet"), limits: q.FleetLimits, managers: map[string]*PersistentManager{}}
			src := s.Manifest.Source
			owner := src.DiskOwnerOperationID
			workspace := filepath.Join(f.dir, owner)
			if kind != "alias" {
				// The inventory builder also stages an unclaimed resume route.
				// The pending direct delete has no such alias.
				if err := os.Remove(filepath.Join(f.dir, r.Command.Identity.OperationID+".json")); err != nil {
					t.Fatal(err)
				}
			}
			c := CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("12", 16), MachineID: src.MachineID, NodeID: src.NodeID, NodeGenerationSHA256: src.NodeGenerationSHA256, StartOperationID: src.StartOperationID, StartCommandSHA256: src.StartCommandSHA256, DiskOwnerOperationID: owner, ProfileSHA256: src.ProfileSHA256, Checkpoints: []CheckpointPin{{CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256()}}}
			target := CleanupDamageTarget{c, s}
			if !target.Valid() {
				t.Fatal("invalid cleanup fixture")
			}
			base := filepath.Join(workspace, "checkpoint-artifacts", s.Manifest.CheckpointID)
			switch kind {
			case "lost_reply", "process_loss", "report_loss", "held_intent", "corrupt_hold", "duplicate_hold", "occupied_hold", "granted", "wire", "wire_corrupt", "wrong_challenge", "duplicate_reply", "changed_hold":
				testCleanupInspectionHold(t, f, workspace, target, kind)
				return
			}
			changeIntegrityByte(t, filepath.Join(base, checkpoint.MemoryFileName))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := ""
			switch kind {
			case "before":
				checkReopenedCleanupHold(t, f, workspace, target, false)
				want = checkpoint.DamageD1
			case "intent", "wrong_intent":
				if kind == "intent" {
					want = checkpoint.DamageD1
				} else {
					c.OperationID = strings.Repeat("13", 16)
				}
				inventoryJSON(t, workspace, "checkpoint-deletions/intent.json", c)
			case "manifest":
				changeIntegrityByte(t, filepath.Join(base, "manifest.json"))
				want = checkpoint.DamageD2
			case "journal":
				if err := os.WriteFile(base+".ownership.json", []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
				want = checkpoint.DamageUnclassified
			case "retired_alias":
				inventoryJSON(t, workspace, fleetRetiredRouteFamily+"/retained.json", c)
			case "wrong_pin":
				target.Cleanup.Checkpoints[0].ManifestSHA256 = strings.Repeat("b", 64)
			case "wrong_exit":
				target.Suspended.SourceExit.Runtime.StartTicks++
			case "busy":
				_, done, err := f.beginRecoveryObservationLocked(ctx, owner)
				if err != nil {
					t.Fatal(err)
				}
				defer done()
			case "canceled":
				cancel()
			}
			before := strictDamageTree(t, root)
			d, err := f.inspectCleanupDamage(ctx, target, func(context.Context, Profile) (checkpoint.Compatibility, error) { return s.Manifest.Compatibility, nil })
			if want != "" {
				if err != nil || !d.Valid() || d.Class != want || d.Trigger != checkpoint.DamageTriggerCleanup || checkpoint.DamageJournalHold(d) != (kind == "journal") {
					t.Fatal("cleanup diagnosis", d.Class, err)
				}
			} else if err == nil || d.CheckpointID != "" {
				t.Fatal("unexpected cleanup diagnosis", d.Class, err)
			}
			if !slices.Equal(before, strictDamageTree(t, root)) || (f.checkpointActivities[owner] != nil) != (kind == "busy") || len(f.managers) != 0 {
				t.Fatal("changed hold or leaked activity")
			}
		})
	}
}

func testCleanupInspectionHold(t *testing.T, f *PersistentFleet, workspace string, target CleanupDamageTarget, kind string) {
	t.Helper()
	c := target.Cleanup
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	old, err := signer.SignCheckpoint(executiongrant.CheckpointCleanupScope, c.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if kind == "held_intent" {
		inventoryJSON(t, workspace, "checkpoint-deletions/intent.json", c)
	}
	path := filepath.Join(workspace, "checkpoint-deletions", cleanupHoldName)
	if kind == "occupied_hold" {
		inventoryJSON(t, workspace, "checkpoint-deletions/"+cleanupHoldName, struct{}{})
	}
	lost := errors.New("lost inspection reply")
	calls := 0
	wire := kind == "wire" || kind == "wire_corrupt"
	signedReply := kind == "granted" || wire || kind == "wrong_challenge" || kind == "changed_hold" || kind == "duplicate_reply"
	if signedReply || kind == "report_loss" {
		changeIntegrityByte(t, filepath.Join(workspace, "checkpoint-artifacts", target.Suspended.Manifest.CheckpointID, checkpoint.MemoryFileName))
	}
	request := func(ctx context.Context, challenge string) (io.ReadCloser, error) {
		calls++
		raw, err := os.ReadFile(path)
		var got cleanupHold
		if err != nil || decode(raw, &got) != nil || got.TargetSHA256 != snapshotHash(target) || got.Challenge != challenge || !operationPattern.MatchString(challenge) {
			t.Fatal("request before exact hold", err)
		}
		if lock, err := persistentLock(workspace); err == nil {
			lock.Close()
			t.Fatal("request outside owner lock")
		} else if !errors.Is(err, ErrBusy) {
			t.Fatal(err)
		}
		if signedReply {
			if kind == "wrong_challenge" {
				challenge = strings.Repeat("a", 32)
			}
			if kind == "duplicate_reply" {
				if err = os.WriteFile(path, append([]byte(`{"Challenge":"discarded",`), raw[1:]...), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "changed_hold" {
				if err = os.WriteFile(path, []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			issued := time.Now().UTC()
			q := CleanupInspection{target, challenge, issued, issued.Add(30 * time.Second), ""}
			grant, err := signer.SignCheckpoint(executiongrant.CheckpointCleanupInspectionScope, q.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, issued, q.ExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(grant)
			if err != nil {
				t.Fatal(err)
			}
			return io.NopCloser(bytes.NewReader(raw)), nil
		}
		return nil, lost
	}
	observations := 0
	observe := func(context.Context, Profile) (checkpoint.Compatibility, error) {
		observations++
		return target.Suspended.Manifest.Compatibility, nil
	}
	if kind == "process_loss" || kind == "report_loss" {
		crashAfterCleanupHold(t, f, target, signer.PublicKey(), path, kind == "report_loss")
	} else if wire {
		var sent cleanupRequestPins
		raw, err := f.prepareCleanupReport(t.Context(), target, signer.PublicKey(), nil, func(call context.Context, body []byte) (io.ReadCloser, error) {
			if json.Unmarshal(body, &sent) != nil || sent != cleanupPins(target, sent.Challenge, "") {
				t.Fatal("unexpected grant pins")
			}
			return request(call, sent.Challenge)
		}, observe)
		var report struct {
			cleanupRequestPins
			Diagnosis checkpoint.DamageDiagnosis
			Digest    string `json:"inspection_sha256"`
		}
		if err != nil || calls != 1 || observations != 1 || json.Unmarshal(raw, &report) != nil || report.cleanupRequestPins != sent || report.Diagnosis.Class != checkpoint.DamageD1 || !digestPattern.MatchString(report.Digest) {
			t.Fatal("inspection report", err)
		}
		restarted := &PersistentFleet{ctx: t.Context(), p: f.p, dir: f.dir, limits: f.limits, managers: map[string]*PersistentManager{}}
		first := sent.Challenge
		before := strictDamageTree(t, workspace)
		recoverReport := func(state, latest string) ([]byte, error) {
			return restarted.recoverPendingCleanupReport(t.Context(), target, func(context.Context, []byte) (io.ReadCloser, error) {
				lock, err := persistentLock(workspace)
				if err != nil {
					t.Fatal("status request held workspace lock", err)
				}
				lock.Close()
				msg, err := json.Marshal(cleanupProgress{first, latest, state, false})
				if err != nil {
					return nil, err
				}
				return io.NopCloser(bytes.NewReader(msg)), nil
			})
		}
		replayed, err := recoverReport("pending", first)
		if err != nil || !bytes.Equal(replayed, raw) {
			t.Fatal("reopened report differs from original", err)
		}
		reject := func(marker, latest string) {
			t.Helper()
			if got, err := restarted.reopenCleanupReport(t.Context(), target, marker, latest); err == nil || len(got) != 0 {
				t.Fatal("reopened mismatched or damaged report", err)
			}
		}
		other := strings.Repeat("a", 32)
		if first == other {
			other = strings.Repeat("b", 32)
		}
		for _, state := range []string{"expired", "recorded", "journal_hold"} {
			if got, err := recoverReport(state, first); !errors.Is(err, ErrRecoveryRequired) || got != nil {
				t.Fatal("unexpected report for", state, err)
			}
		}
		if got, err := recoverReport("pending", other); !errors.Is(err, ErrRecoveryRequired) || got != nil {
			t.Fatal("wrong pending challenge", err)
		}
		reject(other, first)
		reject(first, other)
		rejectContinuation := func(previous string) {
			t.Helper()
			_, _, err := restarted.inspectGrantedCleanupDamage(t.Context(), target, signer.PublicKey(), &cleanupContinuation{first, previous}, func(context.Context, string) (io.ReadCloser, error) {
				t.Fatal("invalid predecessor reached issuer")
				return nil, lost
			}, observe)
			if !errors.Is(err, ErrRecoveryRequired) || observations != 1 {
				t.Fatal("continued without the exact previous report", err)
			}
		}
		rejectContinuation(other)
		if !slices.Equal(before, strictDamageTree(t, workspace)) {
			t.Fatal("report lookup mutated workspace")
		}
		if kind == "wire_corrupt" {
			reportPath := filepath.Join(workspace, "checkpoint-deletions", "report-"+first+".json")
			if err := os.Truncate(reportPath, 1); err != nil {
				t.Fatal(err)
			}
			before = strictDamageTree(t, workspace)
			reject(first, first)
			rejectContinuation(first)
			if !slices.Equal(before, strictDamageTree(t, workspace)) {
				t.Fatal("repaired or removed damaged report")
			}
		}
		if len(restarted.checkpointActivities) != 0 || len(restarted.managers) != 0 {
			t.Fatal("reopened report leaked activity")
		}
	} else {
		q, d, err := f.inspectGrantedCleanupDamage(t.Context(), target, signer.PublicKey(), nil, request, observe)
		if kind == "granted" {
			if err != nil || calls != 1 || observations != 1 || q.SHA256() == "" || d.Class != checkpoint.DamageD1 {
				t.Fatal("granted read", err, d.Class)
			}
			// A D1 diagnosis closes the local chain before issuer contact.
			before := strictDamageTree(t, workspace)
			retry := cleanupContinuation{q.Challenge, q.Challenge}
			sent := false
			_, _, retryErr := f.inspectGrantedCleanupDamage(t.Context(), target, signer.PublicKey(), &retry, func(_ context.Context, fresh string) (io.ReadCloser, error) {
				sent = true
				if fresh == q.Challenge {
					t.Fatal("reused original challenge")
				}
				return nil, lost
			}, observe)
			if sent || !errors.Is(retryErr, ErrRecoveryRequired) || !slices.Equal(before, strictDamageTree(t, workspace)) {
				t.Fatal("continuation changed hold", retryErr)
			}
			retry.First = strings.Repeat("c", 32)
			_, _, retryErr = f.inspectGrantedCleanupDamage(t.Context(), target, signer.PublicKey(), &retry, func(context.Context, string) (io.ReadCloser, error) {
				t.Fatal("wrong original marker reached issuer")
				return nil, lost
			}, observe)
			if retryErr == nil {
				t.Fatal("accepted substituted hold")
			}
		} else if observations != 0 || q.SHA256() != "" || d.CheckpointID != "" {
			t.Fatal("unverified diagnosis")
		} else if signedReply {
			if err == nil || calls != 1 {
				t.Fatal("accepted changed grant or hold", err)
			}
		} else if kind == "occupied_hold" {
			if err == nil || calls != 0 {
				t.Fatal("overwrote prior hold", err)
			}
		} else if !errors.Is(err, lost) || calls != 1 {
			t.Fatal("inspection request", calls, err)
		}
	}
	if kind == "duplicate_hold" {
		raw, err := os.ReadFile(path)
		if err != nil || len(raw) == 0 {
			t.Fatal("reading marker", err)
		}
		var original cleanupHold
		if err = decode(raw, &original); err != nil {
			t.Fatal(err)
		}
		raw = append([]byte(`{"Challenge":"discarded",`), raw[1:]...)
		if err = os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		retry := cleanupContinuation{original.Challenge, original.Challenge}
		_, _, err = f.inspectGrantedCleanupDamage(t.Context(), target, signer.PublicKey(), &retry, func(context.Context, string) (io.ReadCloser, error) {
			t.Fatal("duplicate marker reached issuer")
			return nil, lost
		}, observe)
		if !errors.Is(err, ErrRecoveryRequired) || observations != 0 {
			t.Fatal("accepted ambiguous continuation", err)
		}
	}
	if kind == "corrupt_hold" {
		if err = os.WriteFile(path, []byte("{"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	switch kind {
	case "process_loss", "held_intent", "lost_reply":
		checkReopenedCleanupHold(t, f, workspace, target, true)
	case "corrupt_hold", "duplicate_hold", "occupied_hold", "changed_hold", "duplicate_reply":
		checkReopenedCleanupHold(t, f, workspace, target, false)
	}
	before := strictDamageTree(t, workspace)
	if _, _, err = f.inspectGrantedCleanupDamage(t.Context(), target, signer.PublicKey(), nil, func(context.Context, string) (io.ReadCloser, error) {
		t.Fatal("reissued inspection")
		return nil, lost
	}, observe); err == nil {
		t.Fatal("accepted replay")
	}
	entries, err := f.entries()
	if err != nil {
		t.Fatal(err)
	}
	m := f.borrowCheckpointSourceLocked(entries[c.StartOperationID])
	defer m.releasePrelaunchBorrowedLock(f)
	if err = executiongrant.VerifyCheckpointFor(signer.PublicKey(), old, executiongrant.CheckpointCleanupScope, c.SHA256(), c.NodeID, c.NodeGenerationSHA256, c.OperationID, time.Now().UTC()); err != nil {
		t.Fatal("pre-issued cleanup grant", err)
	}
	if _, err = m.CleanupCheckpoint(t.Context(), c); !errors.Is(err, ErrRecoveryRequired) || m.lock == nil {
		t.Fatal("reopened cleanup did not refuse under lock", err)
	}
	if !slices.Equal(before, strictDamageTree(t, workspace)) || len(f.checkpointActivities) != 0 || len(f.managers) != 0 {
		t.Fatal("held cleanup mutated owner or leaked activity")
	}
}
