package machines

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

func TestCheckpointDamageInspectionGrant(t *testing.T) {
	resume := transitiontest.OrdinaryResume()
	resume.MachineCommandSHA256 = strings.Repeat("a", 64)
	_, f := transitiontest.DamageFence(resume, strings.Repeat("e", 32), strings.Repeat("ef", 16))
	history := make([]hostruntime.CheckpointDamageObservation, checkpointDamageDiagnosisLimit)
	for i := range history {
		o := transitiontest.DamageObservation(resume, fmt.Sprintf("%032x", i+1))
		o.Probe.IssuedAt = resume.IssuedAt.Add(time.Duration(i) * 10 * time.Minute)
		o.Probe.ExpiresAt = o.Probe.IssuedAt.Add(hostruntime.CheckpointDamageProbeWindow)
		o.Diagnosis.ObservedAt = o.Probe.IssuedAt
		o.RequestSHA256 = o.Probe.SHA256()
		history[i] = o
	}
	f.Command.Observation = history[len(history)-1]
	f.Diagnosis = f.Command.Observation.Diagnosis
	f.Command.IssuedAt = f.Diagnosis.ObservedAt
	f.CommandSHA256 = f.Command.SHA256()
	f.CompletedAt = f.Command.IssuedAt
	now := f.CompletedAt.Add(time.Second)
	c := hostruntime.CheckpointDamageInspection{Fence: f, History: history, Policy: checkpoint.DefaultDamagePolicy(), Challenge: strings.Repeat("ab", 16), IssuedAt: now, ExpiresAt: now.Add(30 * time.Second)}
	hash := c.SHA256()
	if hash == "" {
		t.Fatal("full history refused")
	}
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	node, gen := resume.Manifest.Source.NodeID, resume.Identity.NodeGenerationSHA256
	sign := func(scope string) executiongrant.Grant {
		g, err := signer.SignCheckpoint(scope, hash, node, gen, f.Command.OperationID, now, c.ExpiresAt)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	g := sign(executiongrant.CheckpointDamageEvidenceScope)
	public := signer.PublicKey()
	if err = c.VerifyGrant(public, node, gen, c.Challenge, g, now); err != nil {
		t.Fatal(err)
	}
	if c.VerifyGrant(public, node, gen, c.Challenge, g, c.ExpiresAt) == nil ||
		c.VerifyGrant(public, node, gen, c.Challenge, g, now.Add(-time.Nanosecond)) == nil ||
		c.VerifyGrant(public, node, gen, strings.Repeat("ba", 16), g, now) == nil ||
		c.VerifyGrant(public, node, gen, c.Challenge, sign(executiongrant.CheckpointDamageFenceScope), now) == nil ||
		c.VerifyGrant(public, "foreign", gen, c.Challenge, g, now) == nil || c.VerifyGrant(public, node, strings.Repeat("b", 64), c.Challenge, g, now) == nil {
		t.Fatal("accepted wrong authority or time")
	}
	for _, kind := range []string{"prefix", "order", "duplicate", "extra", "policy", "receipt", "journal", "assignment", "last", "challenge"} {
		x := c
		x.History = slices.Clone(c.History)
		first := &x.History[0]
		switch kind {
		case "prefix":
			x.History = x.History[1:]
		case "order":
			x.History[0], x.History[1] = x.History[1], x.History[0]
		case "duplicate":
			first.Probe.ChallengeID = x.History[1].Probe.ChallengeID
			first.RequestSHA256 = first.Probe.SHA256()
		case "extra":
			x.History = append(x.History, *first)
		case "policy":
			x.Policy.D5SpacingSeconds++
		case "receipt":
			x.Fence.CompletedAt = x.Fence.CompletedAt.Add(time.Millisecond)
		case "journal":
			first.Diagnosis = damageInspectionJournal(first.Diagnosis)
		case "assignment":
			first.Probe.Resume.Identity.AssignmentID = strings.Repeat("7", 32)
			first.RequestSHA256 = first.Probe.SHA256()
		case "last":
			x.History = x.History[:len(history)-1]
		case "challenge":
			x.Challenge = first.Probe.ChallengeID
		}
		if x.VerifyGrant(public, node, gen, c.Challenge, g, now) == nil {
			t.Fatal("accepted changed", kind)
		}
		switch kind {
		case "prefix", "receipt", "policy":
			if x.SHA256() == "" {
				t.Fatal("expected independently valid alternative", kind)
			}
		default:
			if x.SHA256() != "" {
				t.Fatal("invalid inspection has digest", kind)
			}
		}
	}
}

func damageInspectionJournal(d checkpoint.DamageDiagnosis) checkpoint.DamageDiagnosis {
	d.Objects[6].State = checkpoint.ObjectDigestMismatch
	d.OwnershipPhase, d.OwnershipRevision = "", 0
	d.Class = checkpoint.DeriveDamageClass(d.Objects, d.Directory)
	return d
}
