package checkpointpublication

import (
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func validBootEvidence(i FenceIntent) BootEvidence {
	boot := "a8b27542-ce6c-43b0-9741-e8ddb2f54c9e"
	if i.BootID == boot {
		boot = "831514f0-1757-4bdf-b4de-69157c1323d5"
	}
	g := hostruntime.HostGeneration{Version: 1, BootID: boot, MachineIDHash: i.Source.HostID,
		Architecture: "amd64", Kernel: "6.8.0", CPUIdentitySHA256: sumBytes([]byte("cpu")), HelperSHA256: sumBytes([]byte("helper")),
		ProfileSHA256: sumBytes([]byte("profile")), WorkspaceDevice: 1, WorkspaceInode: 2, FilesystemType: 3}
	return BootEvidence{Source: i.Source, Reporter: i.Source, Authenticated: true, Nonce: i.Nonce, CheckpointID: i.CheckpointID,
		GenerationSHA256: i.GenerationSHA256, AcceptedGenerationSHA256: g.SHA256(), AcceptedAt: i.IntentAt.Add(time.Second),
		Report:             hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()},
		LastAcceptedBootID: i.BootID, HistoryComplete: true, HistoryCount: 1, SeenBootIDs: []string{i.BootID}}
}

func TestFenceBootEvidence(t *testing.T) {
	at := time.Unix(1_800_000_000, 0).UTC()
	i := FenceIntent{Source: ClassMember{strings.Repeat("a", 32), sumBytes([]byte("source"))},
		CheckpointID: strings.Repeat("c", 32), Nonce: strings.Repeat("d", 32), GenerationSHA256: sumBytes([]byte("previous")),
		BootID: "b265f1b3-2c2f-4aa3-8db3-22b39ed65bd4", ClosedAt: at.Add(-time.Minute), IntentAt: at,
		RevokedAt: at.Add(30 * time.Second), CheckedAt: at.Add(time.Minute)}
	const last = "f3a5be4c-6500-4805-b6d1-1b9ddc9783d3"
	const older = "a2c22654-cd31-4fe9-9379-7be6d1fb0cd4"
	base := func() BootEvidence {
		b := validBootEvidence(i)
		b.LastAcceptedBootID = last
		b.SeenBootIDs = []string{older, i.BootID, last}
		b.HistoryCount = 3
		return b
	}
	if err := validBootEvidence(i).check(i); err != nil {
		t.Fatal(err)
	}
	if err := base().check(i); err != nil {
		t.Fatal(err)
	}
	replacement := base()
	replacement.Reporter.NodeID = strings.Repeat("b", 32)
	replacement.ReenrolledFrom = &i.Source
	if err := replacement.check(i); err != nil {
		t.Fatal(err)
	}
	repin := func(b *BootEvidence) {
		b.Report.SHA256 = b.Report.Generation.SHA256()
		b.AcceptedGenerationSHA256 = b.Report.SHA256
	}
	for name, change := range map[string]func(*BootEvidence){
		"no authentication":      func(b *BootEvidence) { b.Authenticated = false },
		"another source":         func(b *BootEvidence) { b.Source.NodeID = i.CheckpointID },
		"another host":           func(b *BootEvidence) { b.Reporter.HostID = sumBytes([]byte("different")) },
		"unbound reporter":       func(b *BootEvidence) { b.Reporter.NodeID = i.CheckpointID },
		"unrelated reenrollment": func(b *BootEvidence) { b.Reporter.NodeID = i.CheckpointID; b.ReenrolledFrom = &b.Reporter },
		"self reenrollment":      func(b *BootEvidence) { b.ReenrolledFrom = &b.Source },
		"wrong host generation":  func(b *BootEvidence) { b.Report.Generation.MachineIDHash = sumBytes([]byte("different")); repin(b) },
		"tampered generation":    func(b *BootEvidence) { b.Report.Generation.Kernel = "other" },
		"wrong CP digest":        func(b *BootEvidence) { b.AcceptedGenerationSHA256 = sumBytes([]byte("another")) },
		"wrong prior generation": func(b *BootEvidence) { b.GenerationSHA256 = b.Report.SHA256 },
		"wrong checkpoint":       func(b *BootEvidence) { b.CheckpointID = i.Nonce },
		"wrong intent":           func(b *BootEvidence) { b.Nonce = i.CheckpointID },
		"early":                  func(b *BootEvidence) { b.AcceptedAt = i.IntentAt.Add(-time.Second) },
		"same instant":           func(b *BootEvidence) { b.AcceptedAt = i.IntentAt },
		"at revocation":          func(b *BootEvidence) { b.AcceptedAt = i.RevokedAt },
		"after revocation":       func(b *BootEvidence) { b.AcceptedAt = i.RevokedAt.Add(time.Second) },
		"checkpoint boot":        func(b *BootEvidence) { b.Report.Generation.BootID = i.BootID; repin(b) },
		"last boot":              func(b *BootEvidence) { b.Report.Generation.BootID = last; repin(b) },
		"older replay":           func(b *BootEvidence) { b.Report.Generation.BootID = older; repin(b) },
		"nil UUID":               func(b *BootEvidence) { b.Report.Generation.BootID = "00000000-0000-0000-0000-000000000000"; repin(b) },
		"unknown history":        func(b *BootEvidence) { b.HistoryComplete = false },
		"truncated history":      func(b *BootEvidence) { b.SeenBootIDs = b.SeenBootIDs[1:] },
		"duplicate history":      func(b *BootEvidence) { b.SeenBootIDs[0] = last },
		"bad history":            func(b *BootEvidence) { b.SeenBootIDs[0] = "invalid" },
		"missing source boot":    func(b *BootEvidence) { b.SeenBootIDs[1] = "492ff653-ca44-41ff-bd65-b65c142c363d" },
		"missing last boot":      func(b *BootEvidence) { b.LastAcceptedBootID = "492ff653-ca44-41ff-bd65-b65c142c363d" },
	} {
		t.Run(name, func(t *testing.T) {
			b := base()
			change(&b)
			if err := b.check(i); err != ErrFenceContradicted {
				t.Fatal(err)
			}
		})
	}
	for _, when := range []time.Time{{}, i.IntentAt, i.CheckedAt.Add(time.Second)} {
		wrong := i
		wrong.RevokedAt = when
		if err := base().check(wrong); err != ErrFenceContradicted {
			t.Fatal("revocation", when, err)
		}
	}
}
