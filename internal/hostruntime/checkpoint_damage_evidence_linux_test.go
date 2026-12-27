//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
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

func TestCheckpointDamageEvidence(t *testing.T) {
	policy := checkpoint.DefaultDamagePolicy()
	for _, tc := range damageFleetCases() {
		if tc.class == checkpoint.DamageIntact || tc.class == checkpoint.DamageUnclassified {
			continue // Neither case can produce a fence.
		}
		t.Run(tc.name, func(t *testing.T) {
			f := newDamageFenceFixture(t, false)
			tc.damage(t, f.damageFleetFixture)
			cmd := f.fenceCommand(t)
			out, err := f.fleet.fenceCheckpointDamageReceipt(t.Context(), cmd, f.sameBoot, nil)
			if err != nil {
				t.Fatal(err)
			}
			orphan := filepath.Join(f.store(), ".checkpoint-owner-"+strings.Repeat("e", 32))
			if err := os.WriteFile(orphan, []byte("orphan"), 0600); err != nil {
				t.Fatal(err)
			}
			before := strictDamageTree(t, f.root)
			sha := out.Result.SHA256()

			key, err := executiongrant.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			signer, err := executiongrant.NewSigner(key)
			if err != nil {
				t.Fatal(err)
			}
			node, gen := f.resume.Manifest.Source.NodeID, f.resume.Identity.NodeGenerationSHA256
			target := damageInspectionTarget{signer.PublicKey(), node, gen, f.resume.Manifest.CheckpointID, sha}
			var raw []byte
			fetch := func(ctx context.Context, challenge string) (io.ReadCloser, error) {
				if raw == nil {
					now := time.Now().UTC()
					inspection := CheckpointDamageInspection{Fence: out.Result, History: []CheckpointDamageObservation{cmd.Observation}, Policy: policy, Challenge: challenge, IssuedAt: now, ExpiresAt: now.Add(30 * time.Second)}
					grant, err := signer.SignCheckpoint(executiongrant.CheckpointDamageEvidenceScope, inspection.SHA256(), node, gen, cmd.OperationID, now, inspection.ExpiresAt)
					if err != nil {
						t.Fatal(err)
					}
					raw, err = EncodeDamageInspection(inspection, grant)
					if err != nil {
						t.Fatal(err)
					}
				}
				return io.NopCloser(bytes.NewReader(raw)), nil
			}
			evidence, err := f.fleet.inspectGrantedDamageEvidence(t.Context(), target, fetch, f.sameBoot)
			if replay, e := f.fleet.inspectGrantedDamageEvidence(t.Context(), target, fetch, f.sameBoot); e == nil || replay != (checkpoint.DamageEvidence{}) {
				t.Fatal("replayed delivery")
			}
			switch tc.class {
			case checkpoint.DamageD1, checkpoint.DamageD2:
				if err != nil || evidence.FenceSHA256 != sha || evidence.DiagnosisSHA256 != out.Result.Diagnosis.SHA256() || evidence.ManifestSHA256 != f.resume.ManifestSHA256 {
					t.Fatal("expected evidence of the original publication", err)
				}
			default:
				if err == nil || evidence != (checkpoint.DamageEvidence{}) {
					t.Fatal("unexpected evidence for held checkpoint")
				}
			}
			if !slices.Equal(before, strictDamageTree(t, f.root)) || f.fleet.checkpointActivities[f.owner] != nil {
				t.Fatal("inspection changed the workspace or held the activity")
			}
		})
	}
	t.Run("binding", func(t *testing.T) {
		f := newDamageFenceFixture(t, false)
		changeIntegrityByte(t, filepath.Join(f.dir(), checkpoint.MemoryFileName))
		cmd := f.fenceCommand(t)
		accepted := cmd.Observation.Diagnosis
		refuse := func(command CheckpointDamageFenceCommand, sha string, sample checkpoint.DamageDiagnosis, observe func(context.Context, Profile) (checkpoint.Compatibility, error)) {
			t.Helper()
			got, err := f.fleet.inspectDamageEvidence(t.Context(), command, sha, []checkpoint.DamageDiagnosis{sample}, policy, observe)
			if err == nil || got != (checkpoint.DamageEvidence{}) || f.fleet.checkpointActivities[f.owner] != nil {
				t.Fatal("unbound evidence or leaked activity")
			}
		}
		wrong := strings.Repeat("f", 64)
		refuse(cmd, wrong, accepted, f.sameBoot)
		out, err := f.fleet.fenceCheckpointDamageReceipt(t.Context(), cmd, f.sameBoot, nil)
		if err != nil {
			t.Fatal(err)
		}
		sha := out.Result.SHA256()
		refuse(cmd, wrong, accepted, f.sameBoot)
		other := cmd
		other.OperationID = strings.Repeat("f3", 16)
		refuse(other, sha, accepted, f.sameBoot)
		stale := accepted
		stale.ObservedAt = stale.ObservedAt.Add(-time.Nanosecond)
		refuse(cmd, sha, stale, f.sameBoot)
		refuse(cmd, sha, accepted, func(context.Context, Profile) (checkpoint.Compatibility, error) {
			current := f.resume.Manifest.Compatibility
			current.HostBootID = "fedcba98-7654-3210-fedc-ba9876543210"
			return current, nil
		})
		// Change only the durable receipt after initial admission. A valid
		// replacement under the same command still has a different hash.
		path := filepath.Join(f.journal(), f.resume.Identity.OperationID+checkpointDamageFenceSuffix)
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		changed := false
		refuse(cmd, sha, accepted, func(ctx context.Context, p Profile) (checkpoint.Compatibility, error) {
			replacement := out.Result
			replacement.CompletedAt = replacement.CompletedAt.Add(time.Nanosecond)
			raw, err := json.Marshal(replacement)
			if err != nil || !replacement.ValidFor(cmd) || os.WriteFile(path, append(raw, '\n'), 0600) != nil {
				t.Fatal("replacement fixture")
			}
			changed = true
			return f.sameBoot(ctx, p)
		})
		if !changed {
			t.Fatal("did not reach fence recheck")
		}
		if err := os.WriteFile(path, original, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.dir()+".ownership.json", []byte("{}\n"), 0600); err != nil {
			t.Fatal(err)
		}
		before := strictDamageTree(t, f.root)
		refuse(cmd, sha, accepted, f.sameBoot)
		if !slices.Equal(before, strictDamageTree(t, f.root)) {
			t.Fatal("damaged journal hold modified the workspace")
		}
	})
}
