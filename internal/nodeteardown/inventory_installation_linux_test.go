package nodeteardown

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"golang.org/x/sys/unix"
)

func TestOriginalInstallationReview(t *testing.T) {
	for _, name := range []string{"stable", "compact", "locked after reboot", "plan changed", "reboot", "same boot device", "same boot mount", "foreign UUID", "other inode", "other host", "wrong DATA", "other enrollment", "plan bytes", "file pin", "intent", "completion", "missing identity", "lock lost", "journal changed", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, fixtureOptions{workspace: true})
			mount, err := statxMountID(unix.AT_FDCWD, f.host(fxData))
			if err != nil {
				t.Fatal(err)
			}
			f.ip.Snapshot.MountID = strconv.FormatUint(mount, 10)
			f.live(func(h *liveHost) { h.MountID = f.ip.Snapshot.MountID })
			if name == "locked after reboot" {
				f.ip.Snapshot.BootID = fxBootB
				f.ip.Snapshot.MountID = strconv.FormatUint(mount+1, 10)
				f.ip.Snapshot.DataDevice++
			}
			f.ip = serviceinstall.SealPlan(f.ip)
			if name == "compact" {
				pretty, err := json.MarshalIndent(f.ip, "", "  ")
				if err != nil || len(pretty) >= maxConfigFile {
					t.Fatal("unexpected fixture size", err)
				}
				f.ip.Snapshot.Kernel += strings.Repeat("x", maxConfigFile-len(pretty))
				f.ip = serviceinstall.SealPlan(f.ip)
			}
			raw, err := serviceinstall.PlanFileBytes(f.ip)
			if err != nil {
				t.Fatal(err)
			}
			ip, err := serviceinstall.ParsePlan(raw)
			if err != nil {
				t.Fatal(err)
			}
			f.complete()
			f.enroll(fxNodeID)
			drillTwoWorkspace(f)
			f.env.Lock = func(data string) (io.Closer, error) { return serviceinstall.LockInstallData(f.host(data)) }
			decision := Decision{Version: DecisionVersion, Kind: DecisionKind, Use: UseLabDrill, Hostname: "td-host", MachineIDHash: fxMachine, InstallPlanDigest: ip.Digest, Enrollment: EnrollmentEnrolled, NodeID: fxNodeID, WorkloadTeardown: WorkloadTeardownCompleted, Reason: "disposable fixture", DecidedBy: "reviewer", Reference: "test"}
			in := Input{InstallPlan: ip, InstallPlanFileSHA256: FileSHA256(raw), Decision: &decision, DecisionSHA256: FileSHA256(dvJSON(t, decision))}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			before, err := Build(ctx, f.env, in)
			if err != nil || !before.Applicable {
				t.Fatal(err, before.Unattributed)
			}
			data, ok := originalDataDigest(ip, before.Host)
			if !ok {
				t.Fatal("original identity")
			}
			expected := installationObservation{NodeID: fxNodeID, Journal: before.Install, DataIdentity: data}
			valid := name == "stable" || name == "compact" || name == "locked after reboot"
			if valid && !expected.matchesRetainedPlan(before.Host, raw) {
				t.Fatal("retained plan refused")
			}
			switch name {
			case "reboot", "same boot device", "same boot mount", "foreign UUID", "other inode", "other host", "wrong DATA":
				live := before.Host
				switch name {
				case "reboot":
					live.BootID = fxBootB
					live.DataDevice++
					live.MountID = "987654"
				case "same boot device":
					live.DataDevice++
				case "same boot mount":
					live.MountID = "987654"
				case "foreign UUID":
					live.BootID = fxBootB
					live.FilesystemUUID = fxFSUUIDB
				case "other inode":
					live.DataInode++
				case "other host":
					live.MachineIDHash = sha([]byte("other"))
				case "wrong DATA":
					live.DataDir += "-other"
				}
				got, valid := originalDataDigest(ip, live)
				if valid != (name == "reboot") || valid && got != data || !valid && got != [32]byte{} {
					t.Fatal("identity comparison", valid)
				}
				return
			case "other enrollment":
				expected.NodeID = "other"
			case "plan bytes":
				raw = append(raw, ' ')
				expected.Journal.InstallPlanFileSHA256 = FileSHA256(raw)
				in.InstallPlanFileSHA256 = FileSHA256(raw)
			case "file pin":
				in.InstallPlanFileSHA256 = sha([]byte("other"))
			case "intent":
				expected.Journal.IntentSHA256 = sha([]byte("other"))
			case "completion":
				expected.Journal.CompleteSHA256 = sha([]byte("other"))
			case "missing identity":
				expected.DataIdentity = [32]byte{}
			}
			called := false
			plan, err := buildForReview(ctx, f.env, in, nil, func(p *planner, host Host, recheck func() bool) error {
				called = true
				observed, ok := p.compareOriginalInstallation(raw, expected, host, func() bool {
					if !recheck() {
						t.Fatal("unchanged review")
					}
					switch name {
					case "plan changed":
						raw[0] ^= 1
					case "lock lost":
						if err := unix.Flock(int(p.env.heldData.Fd()), unix.LOCK_UN); err != nil {
							t.Fatal(err)
						}
					case "journal changed":
						if err := os.WriteFile(f.host(fxData+"/service-install/complete.json"), []byte("{}"), 0600); err != nil {
							t.Fatal(err)
						}
					case "cancelled":
						cancel()
					}
					return true
				})
				var want teardownproof.Installation
				if ok {
					want = teardownproof.Installation{NodeID: fxNodeID, PlanDigest: ip.Digest, PlanFile: FileSHA256(raw), Intent: before.Install.IntentSHA256, Complete: before.Install.CompleteSHA256, DataIdentity: data}
				}
				if observed != want {
					t.Fatal("partial or incorrect installation observation")
				}
				if ok != valid {
					t.Fatal("comparison", ok)
				}
				if !ok {
					return errInventoryPreview
				}
				return nil
			})
			if !called || (err == nil) != valid || !reflect.DeepEqual(plan, Plan{}) {
				t.Fatal(called, err)
			}
			lock, err := f.env.Lock(fxData)
			if err != nil {
				t.Fatal(err)
			}
			lock.Close()
		})
	}
}

// Independently encoded with Python json.dumps using compact separators,
// preserving the original field order and the NUL-terminated v1 domain.
func TestOriginalDataDigestVector(t *testing.T) {
	var ip serviceinstall.Plan
	ip.Config.Installer.DataDir = fxData
	s := &ip.Snapshot
	s.DataDir, s.MachineIDHash, s.BootID, s.FilesystemUUID = fxData, fxMachine, fxBoot, fxFSUUID
	s.MountID, s.DataDevice, s.DataInode = "42", 2049, 8192
	live := Host{Hostname: "td-host", MachineIDHash: fxMachine, DataDir: fxData, BootID: fxBootB, FilesystemUUID: fxFSUUID, MountID: "48", DataDevice: 2050, DataInode: 8192}
	got, ok := originalDataDigest(ip, live)
	if !ok || fmt.Sprintf("%x", got) != "81f91fbba70034b8128220398eba21f39a9189d0958b4e8bf2aef7b6b0a7d141" {
		t.Fatalf("DATA digest %x, valid=%t", got, ok)
	}
}
