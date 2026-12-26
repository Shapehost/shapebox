package serviceinstall

import (
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
)

func TestUpgradeCandidateLimits(t *testing.T) {
	f := newUpgradeFixture(t)
	var auth upgradeAuthorization
	if !canonicalUpgradeRecord(string(f.sign(t)), &auth) {
		t.Fatal("authorization")
	}
	plan := upgradeJournalPlan{Version: 1, Binding: f.b, Authorization: auth}
	proof := upgradeHistoricalProof{f.e, f.now}
	dev, ino := proof.Generation.CgroupDevice, proof.Generation.CgroupInode+1
	target, err := expectedUpgradeGeneration(plan, proof, false, ino)
	if err != nil {
		t.Fatal(err)
	}
	challenge := hash([]byte("fresh"))
	base := hostruntime.CandidateLimits{Version: 1, Scope: hostruntime.CandidateLimitsScope, Challenge: challenge, Stack: hostruntime.StoppedStackObservation{Version: 1, Scope: "stopped_stack_observation", SHA256: target.StoppedStackSHA256()}, ProfileSHA256: target.EffectiveRuntimeProfile().SHA256(), MemoryMax: "805306368", CPUMax: "100000 100000", PidsMax: "64"}
	for _, name := range []string{"match", "cpu", "memory", "pids", "source", "device", "inode", "stale", "zero", "scope", "version", "profile", "absent", "leading_zero", "period", "fraction", "overflow", "unlimited", "out_of_range", "invalid_plan"} {
		t.Run(name, func(t *testing.T) {
			p, c, d, i, q := plan, base, dev, ino, challenge
			// Include a plausible incompatible limit even in uncertain replies.
			c.PidsMax = "65"
			var wantErr error = ErrRecoveryRequired
			want := false
			switch name {
			case "match":
				c = base
				wantErr = nil
			case "cpu":
				c = base
				c.CPUMax = "200000 100000"
				want, wantErr = true, nil
			case "memory":
				c = base
				c.MemoryMax = "1073741824"
				want, wantErr = true, nil
			case "pids":
				want, wantErr = true, nil
			case "source":
				source := proof.Generation
				source.CgroupInode = i
				c.Stack.SHA256 = source.StoppedStackSHA256()
			case "device":
				d++
			case "inode":
				i++
			case "stale":
				q = hash([]byte("old"))
			case "zero":
				q = strings.Repeat("0", 64)
				c.Challenge = q
			case "scope":
				c.Scope = c.Stack.Scope
			case "version":
				c.Version++
			case "profile":
				c.ProfileSHA256 = q
			case "absent":
				c.MemoryMax = ""
			case "leading_zero":
				c.PidsMax = "065"
			case "period":
				c.CPUMax = "200000 200000"
			case "fraction":
				c.MemoryMax = "805306369"
			case "overflow":
				c.MemoryMax = "9223372036854775808"
			case "unlimited":
				c.CPUMax = "max 100000"
			case "out_of_range":
				c.PidsMax = "65537"
			case "invalid_plan":
				p.Version++
			}
			got, err := incompatibleCandidateLimits(p, proof, d, i, q, c)
			if err != wantErr || got != want {
				t.Fatal(got, err, target.EffectiveRuntimeProfile())
			}
		})
	}
}
