package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type fakeRunner struct {
	calls int
	e     Evidence
	err   error
}

func (f *fakeRunner) Run(context.Context, Profile, string) (Evidence, error) {
	f.calls++
	return f.e, f.err
}
func fixture(t *testing.T) (Profile, *fakeRunner) {
	t.Helper()
	// SEC-90 slice 5a: the operations journal checks its pinned workspace on
	// the descriptor as validateProfile checks it by path (root-owned).
	if os.Geteuid() != 0 {
		t.Skip("the smoke operations journal requires a root-owned workspace")
	}
	p := Profile{Version: 1, Workspace: t.TempDir(), UID: 61001, GID: 61001}
	for _, a := range []*Artifact{&p.Firecracker, &p.Jailer, &p.Kernel, &p.RootFS, &p.DataDisk} {
		a.SHA256 = profileHash(Profile{})
	}
	f := &fakeRunner{e: Evidence{Storage: &StorageEvidence{SourceImagesUnchanged: true, Mode: "xfs_reflink_v1", ProbeBytes: 1 << 20, CloneVerified: true, IndependentWrites: true, ReopenedVerified: true, RootImageCloned: true, DataImageCloned: true}, CgroupLimits: map[string]string{"memory.max": "805306368", "cpu.max": "100000 100000", "pids.max": "64"}, VMState: "Running", GuestBootID: "test-boot-id", GuestReady: true, BlockProbeVerified: true, CleanupVerified: true, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, RuntimeUID: 61001, SeccompMode: 2}}
	return p, f
}

const testID = "0123456789abcdef0123456789abcdef"

func TestReplayAndProfileConflict(t *testing.T) {
	p, f := fixture(t)
	r, e := run(context.Background(), p, testID, f, fixedGeneration)
	if e != nil || !r.Success || r.Ready {
		t.Fatal(r, e)
	}
	again, e := run(context.Background(), p, testID, f, fixedGeneration)
	if e != nil || !reflect.DeepEqual(r, again) || f.calls != 1 {
		t.Fatal("replay changed or relaunched", e)
	}
	p.UID++
	if _, e = run(context.Background(), p, testID, f, fixedGeneration); !errors.Is(e, ErrProfileConflict) {
		t.Fatal(e)
	}
}
func TestCleanupFailureBlocksEveryOperation(t *testing.T) {
	p, f := fixture(t)
	f.e.CleanupVerified = false
	if _, e := run(context.Background(), p, testID, f, fixedGeneration); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal(e)
	}
	f.e.CleanupVerified = true
	for _, id := range []string{testID, "1123456789abcdef0123456789abcdef"} {
		if _, e := run(context.Background(), p, id, f, fixedGeneration); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal(e)
		}
	}
	if f.calls != 1 {
		t.Fatal("unsafe relaunch")
	}
}
func TestCleanFailureDurableReceipt(t *testing.T) {
	p, f := fixture(t)
	f.err = errors.New("private diagnostics")
	r, e := run(context.Background(), p, testID, f, fixedGeneration)
	if e != nil || r.Success || r.ErrorCode != "smoke_failed" {
		t.Fatal(r, e)
	}
	again, e := run(context.Background(), p, testID, f, fixedGeneration)
	if e != nil || !reflect.DeepEqual(r, again) || f.calls != 1 {
		t.Fatal("failed receipt not replayed", e)
	}
}
func TestUnknownJournalAndMalformedIDFailClosed(t *testing.T) {
	p, f := fixture(t)
	if _, e := run(context.Background(), p, "../bad", f, fixedGeneration); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	dir := filepath.Join(p.Workspace, "operations")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "unexpected"), []byte("x"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := run(context.Background(), p, testID, f, fixedGeneration); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal(e)
	}
	if f.calls != 0 {
		t.Fatal("runner called")
	}
}
func TestIncompleteIntentNeverRuns(t *testing.T) {
	p, f := fixture(t)
	dir := filepath.Join(p.Workspace, "operations")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, testID+".intent.json"), []byte(`{"operation_id":`), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := run(context.Background(), p, testID, f, fixedGeneration); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal(e)
	}
}
func TestProfileHashBindsArtifactsAndUID(t *testing.T) {
	p, _ := fixture(t)
	hash := profileHash(p)
	p.Kernel.SHA256 = "changed"
	if profileHash(p) == hash {
		t.Fatal("artifact omitted from digest")
	}
	hash = profileHash(p)
	p.UID++
	if profileHash(p) == hash {
		t.Fatal("UID omitted from digest")
	}
}

func TestMissingRunningEvidenceCannotPass(t *testing.T) {
	for _, missing := range []string{"state", "boot_id"} {
		t.Run(missing, func(t *testing.T) {
			p, f := fixture(t)
			if missing == "state" {
				f.e.VMState = "Paused"
			} else {
				f.e.GuestBootID = ""
			}
			r, e := run(context.Background(), p, testID, f, fixedGeneration)
			if e != nil || r.Success || r.ErrorCode != "smoke_failed" {
				t.Fatalf("incomplete evidence passed: %+v %v", r, e)
			}
		})
	}
}

func TestRequiredNetworkEvidenceIsNotOptional(t *testing.T) {
	for _, name := range []string{"missing", "positive-only", "missing-counter", "complete"} {
		t.Run(name, func(t *testing.T) {
			p, f := fixture(t)
			p.RestrictedNetwork = true
			n := &NetworkEvidence{Mode: "restricted_ipv4_egress", DNS: true, HTTP: true, TCP443: true, PrivateDenied: true, MetadataDenied: true, GatewayDenied: true, OtherPortDenied: true, SpoofedIPDenied: true, SpoofedMACDenied: true, IPv6Denied: true, Counters: map[string]uint64{"private_drops": 2, "host_drops": 1, "other_drops": 1, "ip_spoof_drops": 1, "mac_spoof_drops": 1, "ipv6_drops": 1}}
			switch name {
			case "missing":
				n = nil
			case "positive-only":
				n = &NetworkEvidence{Mode: "restricted_ipv4_egress", DNS: true, HTTP: true, TCP443: true}
			case "missing-counter":
				delete(n.Counters, "mac_spoof_drops")
			}
			f.e.Network = n
			receipt, err := run(context.Background(), p, testID, f, fixedGeneration)
			if err != nil || receipt.Success != (name == "complete") || receipt.Ready {
				t.Fatal("network requirement not enforced", receipt, err)
			}
		})
	}
}

func fixedGeneration(_ context.Context, p Profile) (HostGeneration, error) {
	return HostGeneration{Version: 1, BootID: "01234567-89ab-cdef-0123-456789abcdef", MachineIDHash: profileHash(p), Architecture: "amd64", Kernel: "test", CPUIdentitySHA256: profileHash(p), HelperSHA256: profileHash(p), ProfileSHA256: profileHash(p), WorkspaceDevice: 1, WorkspaceInode: 2, FilesystemType: 3}, nil
}

func TestMissingOrWrongEffectiveLimitsCannotPass(t *testing.T) {
	for _, name := range []string{"missing", "memory.max", "cpu.max", "pids.max"} {
		t.Run(name, func(t *testing.T) {
			p, f := fixture(t)
			if name == "missing" {
				f.e.CgroupLimits = nil
			} else {
				f.e.CgroupLimits[name] = "max"
			}
			r, e := run(context.Background(), p, testID, f, fixedGeneration)
			if e != nil || r.Success {
				t.Fatal(r, e)
			}
		})
	}
}

func TestIncompleteStorageEvidenceCannotPass(t *testing.T) {
	for _, missing := range []string{"all", "root", "writes"} {
		t.Run(missing, func(t *testing.T) {
			p, f := fixture(t)
			switch missing {
			case "all":
				f.e.Storage = nil
			case "root":
				f.e.Storage.RootImageCloned = false
			case "writes":
				f.e.Storage.IndependentWrites = false
			}
			r, e := run(context.Background(), p, testID, f, fixedGeneration)
			if e != nil || r.Success {
				t.Fatal("incomplete storage accepted", r, e)
			}
		})
	}
}
