package checkpoint

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"reflect"
	"strings"
	"testing"
	"time"
)

func fixtureManifest() Manifest {
	id := strings.Repeat("a", 32)
	hash := strings.Repeat("b", 64)
	shape := runtimeprofile.Legacy()
	return Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: id,
		Source:        Source{ProjectID: id, MachineID: id, Generation: 1, AssignmentID: id, AssignmentEpoch: 1, NodeID: "node-lab", NodeGenerationSHA256: hash, StartOperationID: id, StartCommandSHA256: hash, SuspendOperationID: strings.Repeat("c", 32), SuspendCommandSHA256: strings.Repeat("d", 64), DiskOwnerOperationID: id, ArtifactPolicyID: "policy-v1", NetworkMode: "isolated_no_nic", ProfileSHA256: hash, RuntimeProfileSHA256: shape.SHA256(), KernelSHA256: hash, RootFSSHA256: hash, DataDiskSHA256: hash, FirecrackerSHA256: hash, JailerSHA256: hash, GuestBootID: "12345678-1234-1234-1234-123456789abc"},
		Compatibility: Compatibility{Architecture: "amd64", HostID: "host-lab", HostBootID: "12345678-1234-1234-1234-123456789abd", HostKernel: "6.8.0", CPUFingerprintSHA256: hash, MicrocodeFingerprintSHA256: hash, FirecrackerVersion: "v1.12.0", JailerVersion: "v1.12.0", DeviceLayoutSHA256: hash}, Resources: shape,
		Artifacts: Artifacts{Root: Artifact{64 << 20, hash}, Data: Artifact{64 << 20, hash}, Memory: Artifact{shape.MemoryMiB << 20, hash}, State: Artifact{4096, hash}}, CreatedAt: time.Date(2026, 11, 14, 12, 0, 0, 123, time.UTC)}
}
func TestManifestCanonicalBinding(t *testing.T) {
	m := fixtureManifest()
	if !m.Valid() || m.SHA256() == "" {
		t.Fatal("fixture invalid")
	}
	raw, _ := json.Marshal(m)
	got, e := DecodeManifest(raw)
	if e != nil || got != m {
		t.Fatal("roundtrip", e)
	}
	// Every scalar component participates in the hash, including source generation
	// and compatibility fingerprints. Validation remains a separate syntactic gate.
	var walk func(reflect.Value)
	walk = func(v reflect.Value) {
		for i := 0; i < v.NumField(); i++ {
			f := v.Field(i)
			if f.Type() == reflect.TypeOf(time.Time{}) {
				continue
			}
			switch f.Kind() {
			case reflect.Struct:
				walk(f)
			case reflect.String:
				old := f.String()
				next := old + "x"
				if digest.MatchString(old) || identifier.MatchString(old) {
					next = "e" + old[1:]
					if next == old {
						next = "f" + old[1:]
					}
				}
				f.SetString(next)
				if m.SHA256() == got.SHA256() {
					t.Fatal("unbound string", v.Type().Field(i).Name)
				}
				f.SetString(old)
			case reflect.Int, reflect.Int64:
				old := f.Int()
				f.SetInt(old + 1)
				if m.SHA256() == got.SHA256() {
					t.Fatal("unbound integer", v.Type().Field(i).Name)
				}
				f.SetInt(old)
			}
		}
	}
	walk(reflect.ValueOf(&m).Elem())
	changed := m
	changed.CreatedAt = changed.CreatedAt.Add(time.Nanosecond)
	if changed.SHA256() == m.SHA256() {
		t.Fatal("time unbound")
	}
	changed = m
	changed.Source.Generation++
	if !changed.Valid() || changed.SHA256() == m.SHA256() {
		t.Fatal("generation identity")
	}
	changed = m
	changed.CreatedAt = m.CreatedAt.In(time.FixedZone("offset", 3600))
	if changed.Valid() || changed.Canonical() != m || changed.SHA256() != m.SHA256() {
		t.Fatal("UTC normalization")
	}
}
func TestManifestRejectsInvalidComponents(t *testing.T) {
	for name, mutate := range map[string]func(*Manifest){
		"memory": func(m *Manifest) { m.Artifacts.Memory.Bytes-- }, "state": func(m *Manifest) { m.Artifacts.State.Bytes = MaxStateBytes + 1 }, "disk": func(m *Manifest) { m.Artifacts.Root.Bytes = m.Resources.DiskMiB << 20 }, "overflow": func(m *Manifest) { m.Artifacts.Data.Bytes = 1 << 62 }, "shape mismatch": func(m *Manifest) { m.Resources.VCPUs++ }, "same operations": func(m *Manifest) { m.Source.SuspendOperationID = m.Source.StartOperationID }, "epoch": func(m *Manifest) { m.Source.AssignmentEpoch = 2 }, "gen0": func(m *Manifest) { m.Source.Generation = 0 }, "genbound": func(m *Manifest) { m.Source.Generation = 1025 }, "offline": func(m *Manifest) { m.Kind = "offline" }, "incremental": func(m *Manifest) { m.SnapshotType = "diff" }, "remote": func(m *Manifest) { m.Durability = "remote" }, "network": func(m *Manifest) { m.Source.NetworkMode = "" }, "arch": func(m *Manifest) { m.Compatibility.Architecture = "riscv64" }, "time": func(m *Manifest) { m.CreatedAt = time.Time{} }, "initrd": func(m *Manifest) { m.Source.InitrdSHA256 = "bad" },
	} {
		t.Run(name, func(t *testing.T) {
			m := fixtureManifest()
			mutate(&m)
			if m.Valid() || m.SHA256() != "" {
				t.Fatal("invalid accepted")
			}
		})
	}
}
func TestDecodeManifestStrict(t *testing.T) {
	raw, _ := json.Marshal(fixtureManifest())
	for _, data := range [][]byte{append(append([]byte{}, raw...), '\n'), []byte(string(raw) + "{}"), []byte(strings.Replace(string(raw), `"version":1`, `"version":1,"version":1`, 1)), []byte(strings.Replace(string(raw), `"version":1`, `"unknown":true,"version":1`, 1)), []byte(strings.Repeat("x", MaxManifestBytes+1)), []byte(strings.Replace(string(raw), "Z\"", "+00:00\"", 1))} {
		if _, e := DecodeManifest(data); e != ErrManifest {
			t.Fatal("noncanonical accepted")
		}
	}
}
