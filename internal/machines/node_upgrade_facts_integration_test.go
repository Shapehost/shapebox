//go:build integration

package machines

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
)

// Slice U0 of docs/design/node-service-upgrade.md pins the control-plane facts the
// upgrade design relies on. Each case has a control that passes on an unchanged
// generation, so a refusal is the generation rule and not a broken fixture.

// TestUpgradeFactStoppedMachineAcrossHelperOrBootChange pins §1.4.5 and §1.4.6. A
// machine is stopped and kept, then the node requalifies Ready on a new generation:
//
//   - helper: a new helper release (helper hash, artifact helper and cgroup inode),
//     with an unrevoked pool policy B equal to the new artifacts, as H.4 registers;
//   - boot: the same helper after a reboot (boot ID and cgroup inode).
//
// Restart and snapshot creation of the kept machine are refused (ErrNoCapacity) on
// both. Its delete still completes: the CP never consults the node's current
// generation, and the grant carries the create command's generation. A template keeps
// naming its one policy, so after the helper change template A places nothing and a
// template naming B is needed.
//
// Mutation found each refusal held by more than one predicate. After a boot change the
// restart is refused only by the whole-struct generation rule (restart_generation.go),
// and the snapshot by two generation-bound selects (snapshot.go: snapshotNodeReady and
// the qualified-profile read). After a helper change the restart is refused by the
// template policy's artifact equality in three places (restart.go, the runtime-profile
// capability read, and so before the generation rule is reached) as well as by the
// generation rule; any one of the four alone keeps the refusal.
func TestUpgradeFactStoppedMachineAcrossHelperOrBootChange(t *testing.T) {
	for _, kind := range []string{"same", "helper", "boot"} {
		for _, action := range []string{"start", "snapshot", "delete", "create"} {
			kind, action := kind, action
			if kind == "boot" && action == "create" {
				continue // the artifacts and so the policy are unchanged
			}
			t.Run(kind+"/"+action, func(t *testing.T) {
				s, db, ctx, policy := admissionFixture(t)
				key, e := executiongrant.GenerateKey()
				if e != nil {
					t.Fatal(e)
				}
				if s.signer, e = executiongrant.NewSigner(key); e != nil {
					t.Fatal(e)
				}
				if e = s.ConfigureCapacity(ctx, "admin", "node-a", Capacity{VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); e != nil {
					t.Fatal(e)
				}
				prior := restartReceiptFixture(t)
				prior.OperationID = strings.Repeat("c", 32)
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
				// The base qualification profile differs from each fleet owner's.
				prior.HostGeneration.ProfileSHA256 = strings.Repeat("7", 64)
				priorRaw, priorDigest := sealRestartReceipt(t, &prior)
				requalify(t, ctx, db, "node-a", qualificationtest.Requalification{ID: prior.OperationID, Generation: `$2`, Receipt: `$3::jsonb`, ReceiptSHA256: `$4`, Args: []any{prior.GenerationSHA256, string(priorRaw), priorDigest}})
				if _, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$1 WHERE id='node-a'`, prior.GenerationSHA256); e != nil {
					t.Fatal(e)
				}
				template := admissionTemplate(t, s, ctx, policy)
				machine, _, e := s.Create(ctx, "operator", "project", "kept", template.ID)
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
				snapshotStopFixture(t, s, ctx, cert, first, "operator", "project", true)

				policyB := ""
				if kind != "same" {
					next := prior
					generation := *prior.HostGeneration
					next.HostGeneration = &generation
					next.OperationID = strings.Repeat("b", 32)
					generation.CgroupInode++ // every helper restart
					switch kind {
					case "helper":
						generation.HelperSHA256 = strings.Repeat("f", 64)
						changed := *generation.Artifacts
						changed.Helper = generation.HelperSHA256
						generation.Artifacts = &changed
						raw, _ := json.Marshal(changed)
						policyB = strings.Repeat("9", 32)
						if _, e = db.ExecContext(ctx, `INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES($1,'admin',$1,'lab',$2,repeat('d',64))`, policyB, string(raw)); e != nil {
							t.Fatal(e)
						}
					case "boot":
						generation.BootID = "11234567-89ab-cdef-0123-456789abcdef"
					}
					nextRaw, nextDigest := sealRestartReceipt(t, &next)
					if !next.ValidQualificationEvidence() {
						t.Fatal("invalid replacement qualification")
					}
					ageQualifications(t, ctx, db, 16*time.Minute, `node_id='node-a'`)
					if _, e = db.ExecContext(ctx, `UPDATE node_qualifications SET retired_at=clock_timestamp(),retirement_key=repeat('e',32) WHERE node_id='node-a'`); e != nil {
						t.Fatal(e)
					}
					if _, e = db.ExecContext(ctx, `INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,receipt,accepted_at,valid_until) VALUES($1,'node-a',$1,2,$2,$3,$4::jsonb,clock_timestamp(),clock_timestamp()+interval '15 minutes')`, next.OperationID, next.GenerationSHA256, nextDigest, string(nextRaw)); e != nil {
						t.Fatal(e)
					}
					if _, e = db.ExecContext(ctx, `UPDATE nodes SET qualification_id=$1,qualification_epoch=2,reported_generation=$2,qualification_valid_until=clock_timestamp()+interval '15 minutes' WHERE id='node-a'`, next.OperationID, next.GenerationSHA256); e != nil {
						t.Fatal(e)
					}
				}
				// The refusals below are not "node not Ready": the node is Ready on
				// the new generation, on policy B after a helper change.
				var state string
				if e = db.QueryRowContext(ctx, `SELECT state FROM node_inventory WHERE id='node-a'`).Scan(&state); e != nil || state != "Ready" {
					t.Fatal("node not Ready on the new generation", state, e)
				}
				refused := kind != "same"
				count := func(action string) int {
					var n int
					if e := db.QueryRowContext(ctx, `SELECT count(*) FROM operations WHERE action=$1`, action).Scan(&n); e != nil {
						t.Fatal(e)
					}
					return n
				}
				switch action {
				case "start":
					_, _, e = s.Start(ctx, "operator", "project", machine.ID, "upgrade-start")
					if refused != errors.Is(e, ErrNoCapacity) || (!refused && e != nil) {
						t.Fatal("restart", e)
					}
					if refused && count("machine.start") != 0 {
						t.Fatal("refused restart allocated an operation")
					}
				case "snapshot":
					_, _, e = s.CreateSnapshot(ctx, "operator", "project", machine.ID, "upgrade-snapshot")
					if refused != errors.Is(e, ErrNoCapacity) || (!refused && e != nil) {
						t.Fatal("snapshot", e)
					}
					if refused && count("snapshot.create") != 0 {
						t.Fatal("refused snapshot allocated an operation")
					}
				case "delete":
					d, _, e := s.Delete(ctx, "operator", "project", machine.ID, "upgrade-delete")
					if e != nil {
						t.Fatal("delete request", e)
					}
					auth, e := s.AuthorizeDelete(ctx, cert, first.OperationID, first.SHA256())
					if e != nil || auth.DeleteOperationID != d.OperationID {
						t.Fatal("delete authorization", e)
					}
					// The grant binds the create command's generation, not the
					// node's current one; the helper verifies it against the
					// command it was handed (localhelper/runtime_delete.go).
					if e = executiongrant.VerifyDeleteFor(s.signer.PublicKey(), auth.Grant, first.SHA256(), first.NodeID, first.NodeGeneration, first.OperationID, d.OperationID, time.Now()); e != nil {
						t.Fatal("grant generation", e)
					}
					var raw []byte
					if e = db.QueryRowContext(ctx, `SELECT o.report FROM machine_runtime_observations o JOIN machines m ON m.id=o.machine_id AND o.applied_revision=m.observed_revision WHERE m.id=$1`, machine.ID).Scan(&raw); e != nil {
						t.Fatal(e)
					}
					var stopped RuntimeObservation
					if e = json.Unmarshal(raw, &stopped); e != nil {
						t.Fatal(e)
					}
					done, _, e := s.CompleteDelete(ctx, cert, deleteReceipt(*first, d, stopped))
					if e != nil || !done.ResourcesReleased || done.ObservedState != "deleted" {
						t.Fatal("delete completion", done, e)
					}
				case "create":
					_, _, e = s.Create(ctx, "operator", "project", "new-on-a", template.ID)
					if refused != errors.Is(e, ErrNoCapacity) || (!refused && e != nil) {
						t.Fatal("template A after the upgrade", e)
					}
					if kind == "helper" {
						b, _, e := s.RegisterTemplate(ctx, "admin", strings.Repeat("2", 32), TemplateSpec{Name: "on-b", Pool: "lab", ArtifactPolicyID: policyB, VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512})
						if e != nil {
							t.Fatal("register template B", e)
						}
						if _, _, e = s.Create(ctx, "operator", "project", "new-on-b", b.ID); e != nil {
							t.Fatal("template naming policy B", e)
						}
					}
				}
			})
		}
	}
}

// TestUpgradeFactTransitionAdmitsOnlyResumeRetryable pins §1.4.4: transition admission
// selects a checkpoint only in resume_retryable. An ordinary suspended checkpoint (the
// state a machine suspended before an upgrade is in) and a resuming one have no
// admissible predecessor, whatever else is in place.
func TestUpgradeFactTransitionAdmitsOnlyResumeRetryable(t *testing.T) {
	for _, state := range []string{"resume_retryable", "suspended", "resuming"} {
		state := state
		t.Run(state, func(t *testing.T) {
			s, db, ctx, cert, old, p, ev, artifact := transitionPreparationFixture(t)
			if e := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "policy", p); e != nil {
				t.Fatal(e)
			}
			prep, _, e := s.PrepareCheckpointTransition(ctx, "admin", execProject, old.MachineID, "prep", p.PolicyID, artifact, ev)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.AcceptCheckpointTransitionPreparation(ctx, cert, prep.ID, ev.SHA256()); e != nil {
				t.Fatal(e)
			}
			if _, e = db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles_generation_sha256',$1::text,'runtime_profiles',jsonb_build_array($2::text)) WHERE id=$3`, ev.TargetNodeGenerationSHA256, old.Template.EffectiveRuntimeProfile().SHA256(), old.NodeID); e != nil {
				t.Fatal(e)
			}
			var current string
			if e = db.QueryRowContext(ctx, `SELECT state FROM machine_checkpoints WHERE id=$1`, ev.CheckpointID).Scan(&current); e != nil || current != "resume_retryable" {
				t.Fatal("fixture checkpoint state", current, e)
			}
			if _, e = db.ExecContext(ctx, `UPDATE machine_checkpoints SET state=$2 WHERE id=$1`, ev.CheckpointID, state); e != nil {
				t.Fatal(e)
			}
			var before, after int64
			if e = db.QueryRowContext(ctx, `SELECT count(*) FROM operations`).Scan(&before); e != nil {
				t.Fatal(e)
			}
			_, _, admitted := admitTransitionTest(ctx, s, db, old.MachineID, "admit", prep.ID)
			if e = db.QueryRowContext(ctx, `SELECT count(*) FROM operations`).Scan(&after); e != nil {
				t.Fatal(e)
			}
			if state == "resume_retryable" {
				if admitted != nil || after != before+1 {
					t.Fatal("control admission", admitted, after-before)
				}
				return
			}
			// Admission selects the checkpoint only in resume_retryable twice: in
			// the preparation freshness re-check (ErrConflict,
			// checkpoint_transition_preparation.go) and in the admission select
			// itself (sql.ErrNoRows, checkpoint_transition_admission.go). Either
			// refusal pins the fact; both must go for this to admit.
			if !(errors.Is(admitted, ErrConflict) || errors.Is(admitted, sql.ErrNoRows)) || after != before {
				t.Fatal("checkpoint outside resume_retryable admitted", state, admitted, after-before)
			}
		})
	}
}

// TestUpgradeFactTemplatesAreInsertOnly pins the other half of §1.4.6: no control-plane
// code path rewrites a template's artifact policy, so a rolling upgrade needs new
// templates for the new policy. This is a source scan of the machines package.
func TestUpgradeFactTemplatesAreInsertOnly(t *testing.T) {
	files, e := filepath.Glob("*.go")
	if e != nil || len(files) == 0 {
		t.Fatal("machines sources unavailable", e)
	}
	write := regexp.MustCompile(`(?i)\b(UPDATE|DELETE\s+FROM)\s+machine_templates\b`)
	inserts := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, e := os.ReadFile(f)
		if e != nil {
			t.Fatal(e)
		}
		if write.Match(b) {
			t.Fatalf("%s rewrites machine_templates; review §1.4.6 and Q6", f)
		}
		inserts += strings.Count(string(b), "INSERT INTO machine_templates(")
	}
	if inserts != 1 {
		t.Fatal("template insert path changed", inserts)
	}
}
