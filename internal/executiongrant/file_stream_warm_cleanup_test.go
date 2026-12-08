package executiongrant

import (
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"strings"
	"testing"
	"time"
)

func warmFixture() (guestfilestream.WarmCleanup, time.Time) {
	c, _, now := streamFixture()
	c.IssuedAt = now.Add(-time.Hour)
	c.ExpiresAt = c.IssuedAt.Add(time.Minute)
	target := c.Runtime
	target.MachineGeneration++
	target.AssignmentID = strings.Repeat("c", 32)
	target.StartOperationID = strings.Repeat("d", 32)
	target.StartCommandSHA256 = strings.Repeat("e", 64)
	return guestfilestream.WarmCleanup{Version: 1, Command: c, Target: target, Chain: []guestfilestream.WarmCleanupHop{{Source: c.Runtime, Target: target, CheckpointID: strings.Repeat("f", 32), ManifestSHA256: strings.Repeat("1", 64)}}}, now
}
func TestWarmCleanupAuthorityIsHistoricalAndPurposeBound(t *testing.T) {
	w, now := warmFixture()
	s := testSigner(t)
	for _, scope := range []string{FileStreamWarmReleaseScope, FileStreamWarmLookupScope} {
		g, e := s.SignFileStreamWarm(scope, w, now, now.Add(30*time.Second))
		if e != nil || VerifyFileStreamWarmFor(s.PublicKey(), g, scope, w, now) != nil {
			t.Fatal(e)
		}
		other := FileStreamWarmLookupScope
		if scope == other {
			other = FileStreamWarmReleaseScope
		}
		if VerifyFileStreamWarmFor(s.PublicKey(), g, other, w, now) == nil {
			t.Fatal("lookup/release confused")
		}
		if VerifyFileStreamFor(s.PublicKey(), g, FileStreamReleaseScope, w.Command, nil, now) == nil {
			t.Fatal("ordinary authority accepted warm grant")
		}
		if VerifyFor(s.PublicKey(), g, g.Payload.CommandSHA256, w.Target.NodeID, w.Target.NodeGenerationSHA256, w.Target.StartOperationID, now) == nil {
			t.Fatal("warm grant became launch")
		}
		if VerifyFileStreamWarmFor(s.PublicKey(), g, scope, w, now.Add(31*time.Second)) == nil {
			t.Fatal("expired cleanup accepted")
		}
		for _, change := range []func(*guestfilestream.WarmCleanup){
			func(v *guestfilestream.WarmCleanup) { v.Command.TransferID = strings.Repeat("2", 32) },
			func(v *guestfilestream.WarmCleanup) { v.Command.Name = "other" },
			func(v *guestfilestream.WarmCleanup) { v.Chain[0].ManifestSHA256 = strings.Repeat("3", 64) },
			func(v *guestfilestream.WarmCleanup) {
				v.Target.StartCommandSHA256 = strings.Repeat("4", 64)
				v.Chain[0].Target = v.Target
			},
		} {
			v := w
			v.Chain = append([]guestfilestream.WarmCleanupHop(nil), w.Chain...)
			change(&v)
			if VerifyFileStreamWarmFor(s.PublicKey(), g, scope, v, now) == nil {
				t.Fatal("changed ownership accepted")
			}
		}
	}
	for _, scope := range []string{FileStreamReadScope, FileStreamWriteScope, FileStreamCommitScope, FileStreamPrepareScope, FileStreamReleaseScope} {
		if _, e := s.SignFileStreamWarm(scope, w, now, now.Add(time.Second)); e == nil {
			t.Fatal("data/ordinary scope", scope)
		}
	}
	if _, e := s.SignFileStreamWarm(FileStreamWarmReleaseScope, w, now, now.Add(31*time.Second)); e == nil {
		t.Fatal("excess lease")
	}
}
func TestWarmCleanupRejectsBrokenLineage(t *testing.T) {
	base, _ := warmFixture()
	for name, change := range map[string]func(*guestfilestream.WarmCleanup){
		"empty":        func(v *guestfilestream.WarmCleanup) { v.Chain = nil },
		"disconnected": func(v *guestfilestream.WarmCleanup) { v.Chain[0].Source.StartOperationID = strings.Repeat("9", 32) },
		"boot": func(v *guestfilestream.WarmCleanup) {
			v.Target.GuestBootID = "22222222-2222-2222-2222-222222222222"
			v.Chain[0].Target = v.Target
		},
		"machine": func(v *guestfilestream.WarmCleanup) {
			v.Target.MachineID = strings.Repeat("8", 32)
			v.Chain[0].Target = v.Target
		},
		"skip":  func(v *guestfilestream.WarmCleanup) { v.Target.MachineGeneration++; v.Chain[0].Target = v.Target },
		"epoch": func(v *guestfilestream.WarmCleanup) { v.Target.AssignmentEpoch = 2; v.Chain[0].Target = v.Target },
		"cycle": func(v *guestfilestream.WarmCleanup) {
			v.Target.StartOperationID = v.Command.StartOperationID
			v.Chain[0].Target = v.Target
		},
		"too_many": func(v *guestfilestream.WarmCleanup) { v.Chain = make([]guestfilestream.WarmCleanupHop, 33) },
	} {
		t.Run(name, func(t *testing.T) {
			v := base
			v.Chain = append([]guestfilestream.WarmCleanupHop(nil), base.Chain...)
			change(&v)
			if v.Validate() == nil {
				t.Fatal("unsafe lineage accepted")
			}
		})
	}
	next := base.Target
	next.MachineGeneration++
	next.AssignmentID = strings.Repeat("6", 32)
	next.StartOperationID = strings.Repeat("7", 32)
	next.StartCommandSHA256 = strings.Repeat("8", 64)
	base.Chain = append(base.Chain, guestfilestream.WarmCleanupHop{Source: base.Target, Target: next, CheckpointID: strings.Repeat("9", 32), ManifestSHA256: strings.Repeat("0", 64)})
	base.Target = next
	if base.Validate() != nil {
		t.Fatal("two warm assignments with epoch1 rejected")
	}
	base.Chain[1].CheckpointID = base.Chain[0].CheckpointID
	if base.Validate() == nil {
		t.Fatal("reused checkpoint accepted")
	}
}
