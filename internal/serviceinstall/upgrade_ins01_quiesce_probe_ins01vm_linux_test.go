//go:build linux && integration && ins01vm && ins01cycle && ins01writer && ins01stage && ins01stop && ins01quiesce

package serviceinstall

import (
	"context"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/localhelper"
)

func TestINS01ThawedPermitScope(t *testing.T) {
	pair, install, generation, review := hash([]byte("pair")), hash([]byte("install")), hash([]byte("generation")), hash([]byte("review"))
	pins := pair + install + generation + review
	stop := hash([]byte("shapebox/ins01-stop-admission-test/v1\x00" + pins))
	probe := hash([]byte("shapebox/ins01-thawed-snapshot-test/v1\x00" + pins))
	e := INS01VMEnrollment{Generation: generation}
	if CheckINS01VMThawedReceipt(t.Context(), Plan{}, "", pair, install, e, INS01VMReceipt{}, review, stop) != "stop-approval" ||
		CheckINS01VMStopReceipt(t.Context(), Plan{}, "", pair, install, e, INS01VMReceipt{}, review, probe) != "stop-approval" ||
		CheckINS01VMThawedReceipt(t.Context(), Plan{}, "", pair, install, e, INS01VMReceipt{}, review, probe) != "stop-mode" {
		t.Fatal("a snapshot needs separate approval and an original stop receipt")
	}
}

func TestINS01ThawedReply(t *testing.T) {
	before := time.Now().UTC()
	at, after := before.Add(time.Millisecond), before.Add(2*time.Millisecond)
	const data = "/srv/ins01"
	const boot = "01234567-89ab-cdef-0123-456789abcdef"
	good := localhelper.ProbeResponse{
		Version: localhelper.ProtocolVersion, Scope: localhelper.ProbeScope,
		Snapshot: installer.Snapshot{ObservedAt: at, BootID: boot, DataDir: data, Status: "PreflightPassed"},
	}
	if !ins01ThawedReply(good, before, after, boot, data) || ins01ThawedReply(good, after, before, boot, data) ||
		ins01ThawedReply(good, time.Time{}, after, boot, data) {
		t.Fatal("snapshot time boundary")
	}
	for _, name := range []string{"blocked", "reboot", "ready", "version", "scope", "boot", "data", "stale", "future", "unredacted"} {
		t.Run(name, func(t *testing.T) {
			got := good
			switch name {
			case "blocked":
				got.Snapshot.Status = "Blocked"
			case "reboot":
				got.Snapshot.Status = "NeedsReboot"
			case "ready":
				got.Ready = true
			case "version":
				got.Version++
			case "scope":
				got.Scope = ""
			case "boot":
				got.Snapshot.BootID = ""
			case "data":
				got.Snapshot.DataDir += "/other"
			case "stale":
				got.Snapshot.ObservedAt = before.Add(-time.Nanosecond)
			case "future":
				got.Snapshot.ObservedAt = after.Add(time.Nanosecond)
			case "unredacted":
				got.Snapshot.DataDevice = 1
			}
			if ins01ThawedReply(got, before, after, boot, data) {
				t.Fatal("accepted inconsistent snapshot")
			}
		})
	}
}

func TestINS01ThawedSnapshotRequiresOriginalWriter(t *testing.T) {
	x := new(ins01StopBinding)
	x.self = x
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	b := ins01StageBoundary{originals: func(context.Context) bool {
		t.Fatal("unexpected file check")
		return false
	}}
	for _, step := range []context.Context{nil, ctx, t.Context()} {
		if x.checkThawedSnapshot(step, new(ins01StagedTarget), b, new(ins01ClosedAdmission)) != ErrRecoveryRequired {
			t.Fatal("accepted missing stopped writer")
		}
	}
}
