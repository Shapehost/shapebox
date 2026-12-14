package rebootrequest

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func fixture(t *testing.T) (Review, []byte, []OwnerRow) {
	t.Helper()
	component := func(s string, n uint64) hostruntime.RecoveryRootComponent {
		return hostruntime.RecoveryRootComponent{Path: s, Mode: 0700, Identity: hostruntime.ObjectIdentity{Device: 42, Inode: n}}
	}
	h := strings.Repeat("a", 64)
	artifact := func(name string) hostruntime.Artifact { return hostruntime.Artifact{Path: "/bin/" + name, SHA256: h} }
	p := hostruntime.Profile{Version: 1, Workspace: "/data/runtime/fleet", CgroupRoot: "/sys/fs/cgroup/runtime", UID: 1001, GID: 1002,
		Firecracker: artifact("firecracker"), Jailer: artifact("jailer"), Kernel: artifact("kernel"), RootFS: artifact("root"), DataDisk: artifact("disk")}
	lane := p
	lane.Workspace = "/data/runtime/fleet/qualification"
	lane.PersistentNetworkMode = "restricted_ipv4_egress"
	profile, err := json.Marshal(lane)
	if err != nil {
		t.Fatal(err)
	}
	g := hostruntime.HostGeneration{
		Version: 1, BootID: "ba6a5723-d90f-4d61-bc67-34dbc5dbaed4", MachineIDHash: h, Architecture: "amd64", Kernel: "linux",
		CPUIdentitySHA256: h, HelperSHA256: h, ProfileSHA256: digest(profile), PreflightPolicySHA256: h,
		WorkspaceDevice: 42, WorkspaceInode: 45, FilesystemType: 0x58465342,
		Artifacts: &hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: h, Firecracker: h, Jailer: h, Kernel: h, RootFS: h, DataDisk: h}}
	o := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()}
	var before bytes.Buffer
	if err := json.NewEncoder(&before).Encode(o); err != nil {
		t.Fatal(err)
	}
	r := Review{NodeID: "node", ObservationSHA256: digest(before.Bytes()), GenerationSHA256: o.SHA256,
		Root:    hostruntime.RecoveryRootDescriptor{Version: 1, AllowedParent: component("/data", 43), Components: []hostruntime.RecoveryRootComponent{component("/data/runtime", 46), component(p.Workspace, 44)}, FilesystemType: g.FilesystemType},
		Profile: p, Limits: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 16384}}
	var rows []OwnerRow
	// F-RUN, F-STOP, F-CKP, then a retained historical owner.
	for i := 1; i <= 4; i++ {
		c := hostruntime.RecoveryOwnerClaim{OwnerOperationID: fmt.Sprintf("%032x", i), ProjectID: strings.Repeat("b", 32), MachineID: fmt.Sprintf("%032x", 10+i)}
		r.Owners = append(r.Owners, c)
		rows = append(rows, OwnerRow{r.NodeID, o.SHA256, c})
	}
	return r, before.Bytes(), rows
}

func TestCompose(t *testing.T) {
	r, b, rows := fixture(t)
	raw, pin, err := Compose(r, b, rows)
	if err != nil || pin != fmt.Sprintf("%x", sha256.Sum256(raw)) {
		t.Fatal(pin, err)
	}
	var q hostruntime.RecoveryInventoryRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&q); err != nil {
		t.Fatal(err)
	}
	if q.Version != 2 || q.GenerationWorkspaceRole != hostruntime.RecoveryQualificationLane ||
		q.NodeID != r.NodeID || q.OldGeneration.SHA256() != r.GenerationSHA256 ||
		q.Root.SHA256() != r.Root.SHA256() || q.FleetLimits != r.Limits || q.FleetProfile.Workspace != r.Profile.Workspace ||
		!slices.Equal(q.Owners, r.Owners) || q.OldGenerations != nil || q.UndeliveredTransitions != nil {
		t.Fatal("request binding")
	}
	slices.Reverse(rows)
	again, pin2, err := Compose(r, b, rows)
	if err != nil || pin != pin2 || !bytes.Equal(again, raw) || rows[0].Claim != r.Owners[3] {
		t.Fatal("unstable request or modified input")
	}
}

func TestComposeRefusal(t *testing.T) {
	for _, name := range []string{"pin", "duplicate field", "unknown field", "missing newline", "generation", "node", "root", "workspace", "alias", "limits", "profile", "network", "artifact", "initrd", "path", "omit suspended", "omit historical", "empty", "overflow", "duplicate row", "duplicate owner", "duplicate machine", "project", "invalid id", "foreign node", "other generation"} {
		t.Run(name, func(t *testing.T) {
			r, b, rows := fixture(t)
			want := errScope
			switch name {
			case "pin":
				r.ObservationSHA256 = ""
				want = errObservation
			case "duplicate field", "unknown field", "missing newline":
				if name == "missing newline" {
					b = b[:len(b)-1]
				} else {
					field := `"ready":false,`
					if name == "unknown field" {
						field = `"extra":null,`
					}
					b = append([]byte("{"+field), b[1:]...)
				}
				r.ObservationSHA256 = digest(b)
				want = errObservation
			case "generation":
				r.GenerationSHA256 = ""
				want = errObservation
			case "node":
				r.NodeID = "bad\n"
			case "root":
				r.Root.Components = nil
			case "workspace":
				r.Root.Components[0].Identity.Device++
			case "alias":
				r.Root.Components[1].Identity.Inode = 45
			case "limits":
				r.Limits.MemoryMiB = 1
			case "profile":
				r.Profile.UID++
			case "network":
				r.Profile.PersistentNetworkMode = "other"
			case "artifact":
				r.Profile.RootFS.SHA256 = strings.Repeat("f", 64)
			case "initrd":
				r.Profile.Initrd = &hostruntime.Artifact{}
			case "path":
				r.Profile.DataDisk.Path = "/data/../wrong"
			default:
				want = errOwners
				switch name {
				case "omit suspended":
					rows = append(rows[:2], rows[3])
				case "omit historical":
					rows = rows[:3]
				case "empty":
					rows = nil
					r.Owners = nil
				case "overflow":
					rows = make([]OwnerRow, 1025)
				case "duplicate row":
					rows[1] = rows[0]
				case "duplicate owner":
					r.Owners[1].OwnerOperationID = r.Owners[0].OwnerOperationID
				case "duplicate machine":
					r.Owners[1].MachineID = r.Owners[0].MachineID
				case "project":
					rows[0].Claim.ProjectID = strings.Repeat("f", 32)
				case "invalid id":
					r.Owners[1].MachineID = "bad"
				case "foreign node":
					rows[0].NodeID = "other"
				case "other generation":
					rows[0].GenerationSHA256 = "other"
				}
			}
			if raw, pin, err := Compose(r, b, rows); err != want || raw != nil || pin != "" {
				t.Fatal(pin, err)
			}
		})
	}
}

func TestComposeRejectsQualificationAncestorAlias(t *testing.T) {
	for _, name := range []string{"parent", "intermediate"} {
		t.Run(name, func(t *testing.T) {
			r, b, rows := fixture(t)
			if name == "parent" {
				r.Root.AllowedParent.Identity.Inode = 45
			} else {
				r.Root.Components[0].Identity.Inode = 45
			}
			if !r.Root.Valid() {
				t.Fatal("expected independently valid root descriptor")
			}
			if raw, pin, err := Compose(r, b, rows); err != errScope || raw != nil || pin != "" {
				t.Fatalf("qualification lane aliases %s but got pin %q and error %v", name, pin, err)
			}
		})
	}
}
