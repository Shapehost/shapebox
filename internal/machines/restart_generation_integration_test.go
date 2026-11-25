//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// TestColdRestartAfterOnlyDelegatedCgroupInodeReplacement runs every case
// twice: with the prior qualification row live, and after it was compacted
// into the anchor ledger (docs/qualification-anchor-retention.md §1.2, §5
// item 4). Restart must answer the same on both paths: one rule, no
// re-check of the prior receipt's smoke evidence (prior_smoke_fails is
// allowed on both), and a prior generation that differs in more than the
// delegated cgroup inode (boot, helper, artifacts, preflight policy, ...) is
// refused on both.
func TestColdRestartAfterOnlyDelegatedCgroupInodeReplacement(t *testing.T) {
	for _, kind := range []string{"inode_only", "prior_smoke_fails", "boot", "helper", "profile", "artifacts", "policy", "workspace", "device", "historical_unaccepted", "current_not_ready", "stop_incomplete"} {
		for _, compacted := range []bool{false, true} {
			kind, compacted := kind, compacted
			mode := "live"
			if compacted {
				mode = "compacted"
			}
			t.Run(kind+"/"+mode, func(t *testing.T) {
				s, db, ctx, policy := admissionFixture(t)
				key, e := executiongrant.GenerateKey()
				if e != nil {
					t.Fatal(e)
				}
				s.signer, e = executiongrant.NewSigner(key)
				if e != nil {
					t.Fatal(e)
				}
				prior := restartReceiptFixture(t)
				var manifest []byte
				if e = db.QueryRowContext(ctx, `SELECT manifest FROM node_artifact_policies WHERE id=$1`, policy).Scan(&manifest); e != nil {
					t.Fatal(e)
				}
				var artifacts hostruntime.RuntimeArtifacts
				if e = json.Unmarshal(manifest, &artifacts); e != nil {
					t.Fatal(e)
				}
				prior.HostGeneration.Artifacts = &artifacts
				prior.HostGeneration.HelperSHA256 = artifacts.Helper
				oldRaw, oldDigest := sealRestartReceipt(t, &prior)
				if !prior.ValidQualificationEvidence() {
					t.Fatal("invalid original qualification")
				}
				if _, e = db.ExecContext(ctx, `UPDATE node_qualifications SET generation_sha256=$1,receipt=$2::jsonb,receipt_sha256=$3 WHERE node_id='node-a'`, prior.GenerationSHA256, string(oldRaw), oldDigest); e != nil {
					t.Fatal(e)
				}
				if _, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$1 WHERE id='node-a'`, prior.GenerationSHA256); e != nil {
					t.Fatal(e)
				}
				if kind == "prior_smoke_fails" {
					// The stored prior receipt fails today's smoke predicate;
					// its host generation still passes.
					failing := prior
					failing.Evidence.CleanupVerified = false
					failing.Evidence.SeccompMode = 0
					failingRaw, failingDigest := sealRestartReceipt(t, &failing)
					if failing.ValidQualificationEvidence() || !failing.HostGeneration.ValidQualificationGeneration() {
						t.Fatal("smoke-failing prior fixture")
					}
					if _, e = db.ExecContext(ctx, `UPDATE node_qualifications SET receipt=$1::jsonb,receipt_sha256=$2 WHERE node_id='node-a'`, string(failingRaw), failingDigest); e != nil {
						t.Fatal(e)
					}
				}
				template := admissionTemplate(t, s, ctx, policy)
				machine, _, e := s.Create(ctx, "operator", "project", "initial", template.ID)
				if e != nil {
					t.Fatal(e)
				}
				cert := deliveryCert(t, db, ctx, "node-a")
				first, e := s.NextCommand(ctx, cert)
				if e != nil || first == nil {
					t.Fatal("initial command", e)
				}
				if _, e = s.AckCommand(ctx, cert, first.OperationID, first.SHA256()); e != nil {
					t.Fatal(e)
				}
				observed := runtimeReport(*first, "stopped", true)
				if _, _, e = s.ObserveRuntime(ctx, cert, observed); e != nil {
					t.Fatal(e)
				}
				stop, _, e := s.Stop(ctx, "operator", "project", machine.ID, "stop")
				if e != nil {
					t.Fatal(e)
				}
				if kind != "stop_incomplete" {
					if _, _, e = s.CompleteStop(ctx, cert, StopResult{StopOperationID: stop.OperationID, CommandSHA256: first.SHA256(), Status: observed.Status}); e != nil {
						t.Fatal(e)
					}
				}
				next := prior
				generation := *prior.HostGeneration
				next.HostGeneration = &generation
				next.OperationID = strings.Repeat("b", 32)
				generation.CgroupInode++
				switch kind {
				case "boot":
					generation.BootID = "11234567-89ab-cdef-0123-456789abcdef"
				case "helper":
					generation.HelperSHA256 = strings.Repeat("f", 64)
					copy := *generation.Artifacts
					copy.Helper = generation.HelperSHA256
					generation.Artifacts = &copy
				case "profile":
					generation.ProfileSHA256 = strings.Repeat("f", 64)
				case "artifacts":
					copy := *generation.Artifacts
					copy.RootFS = strings.Repeat("f", 64)
					generation.Artifacts = &copy
				case "policy":
					generation.PreflightPolicySHA256 = strings.Repeat("f", 64)
				case "workspace":
					generation.WorkspaceInode++
				case "device":
					generation.CgroupDevice++
				}
				nextRaw, nextDigest := sealRestartReceipt(t, &next)
				if !next.ValidQualificationEvidence() {
					t.Fatal("invalid replacement qualification")
				}
				// The old receipt is intentionally expired and retired; only the current
				// receipt grants Ready. Historical evidence cannot renew old authority.
				if _, e = db.ExecContext(ctx, `UPDATE node_qualifications SET accepted_at=clock_timestamp()-interval '2 minutes',valid_until=clock_timestamp()-interval '1 minute',retired_at=clock_timestamp(),retirement_key=repeat('e',32) WHERE node_id='node-a'`); e != nil {
					t.Fatal(e)
				}
				if _, e = db.ExecContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,receipt,accepted_at,valid_until) VALUES($1,'node-a',$1,2,$2,$3,$4::jsonb,clock_timestamp(),clock_timestamp()+interval '15 minutes')`, next.OperationID, next.GenerationSHA256, nextDigest, string(nextRaw)); e != nil {
					t.Fatal(e)
				}
				if _, e = db.ExecContext(ctx, `UPDATE nodes SET qualification_id=$1,qualification_epoch=2,reported_generation=$2,qualification_valid_until=clock_timestamp()+interval '15 minutes' WHERE id='node-a'`, next.OperationID, next.GenerationSHA256); e != nil {
					t.Fatal(e)
				}
				if kind == "historical_unaccepted" {
					if _, e = db.ExecContext(ctx, `UPDATE node_qualifications SET accepted_at=NULL,valid_until=NULL,receipt=NULL,receipt_sha256=NULL WHERE id=$1`, prior.OperationID); e != nil {
						t.Fatal(e)
					}
				}
				if kind == "current_not_ready" {
					if _, e = db.ExecContext(ctx, `UPDATE nodes SET qualification_valid_until=clock_timestamp()-interval '1 second' WHERE id='node-a'`); e != nil {
						t.Fatal(e)
					}
				}
				if compacted {
					compactQualificationForTest(t, ctx, db, prior.OperationID, 8*24*time.Hour)
				}
				restarted, replay, e := s.Start(ctx, "operator", "project", machine.ID, "requalified-start")
				if kind != "inode_only" && kind != "prior_smoke_fails" {
					expected := ErrNoCapacity
					if kind == "stop_incomplete" {
						expected = ErrConflict
					}
					if !errors.Is(e, expected) {
						t.Fatal("drift admitted or wrong refusal", kind, e)
					}
					var count int
					if e = db.QueryRowContext(ctx, `SELECT count(*) FROM operations WHERE action='machine.start'`).Scan(&count); e != nil || count != 0 {
						t.Fatal("refused restart allocated operation", count, e)
					}
					return
				}
				if e != nil || replay || restarted.Generation != 2 || restarted.NodeGenerationSHA256 != next.GenerationSHA256 {
					t.Fatal("compatible restart", restarted, e)
				}
				command, e := s.NextCommand(ctx, cert)
				if e != nil || command == nil || command.NodeGeneration != next.GenerationSHA256 || command.PreviousOperationID != first.OperationID || command.PreviousCommandSHA256 != first.SHA256() || command.DiskOwnerOperationID != first.OperationID {
					t.Fatal("new authority or lineage changed", command, e)
				}
				if _, e = s.AuthorizeStart(ctx, cert, first.OperationID, first.SHA256()); !errors.Is(e, ErrConflict) {
					t.Fatal("old generation start authority revived", e)
				}
				tx, e := db.BeginTx(ctx, nil)
				if e != nil {
					t.Fatal(e)
				}
				stored, e := loadCommand(ctx, tx, first.NodeID, first.OperationID)
				tx.Rollback()
				if e != nil || stored.SHA256() != first.SHA256() {
					t.Fatal("historical command mutated", e)
				}
			})
		}
	}
}
