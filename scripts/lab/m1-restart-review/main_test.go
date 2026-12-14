package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/scripts/lab/m1review"
)

func fixture(t *testing.T) request {
	const data = "/var/lib/shapebox"
	t.Helper()
	now := time.Unix(1780000000, 0).UTC()
	sha := strings.Repeat("a", 64)
	agent := installer.Artifact{Kind: "node-agent", Path: "/opt/shapebox-input/node-agent", SHA256: sha}
	pin := func(name string) serviceinstall.Pin {
		return serviceinstall.Pin{Path: "/etc/shapebox-input/" + name, SHA256: sha}
	}
	trust, profile := pin("runtime.json"), pin("profile.json")
	p := serviceinstall.Plan{
		Version: 1, CreatedAt: now, AutomaticQualification: true,
		Account: serviceinstall.Account{Name: "shapebox", UID: 61002, GID: 61002, Home: "/nonexistent", Shell: "/usr/sbin/nologin"},
		Agent:   agent, NodeConfig: pin("node.json"), ServerCA: pin("server.pem"), NodeCA: pin("node.pem"), HelperPreflight: pin("preflight.json"), RuntimeTrust: &trust, SmokeProfile: &profile,
		Snapshot: installer.Snapshot{Status: "PreflightPassed", ObservedAt: now, DataDir: data, MachineIDHash: sha, MountID: "42", DataDevice: 25, DataInode: 12, FilesystemUUID: "c2b3c4d5-1234-4321-8123-456789012345", BootID: "a2b3c4d5-1234-4321-8123-456789012345", Artifacts: []installer.ArtifactObservation{{Kind: agent.Kind, Path: agent.Path, SHA256: sha, SizeBytes: 10}}},
	}
	p.Config = serviceinstall.Config{
		Installer:           installer.Config{EnableService: true, DataDir: data, Artifacts: []installer.Artifact{agent}, MinMemoryBytes: 1, MinDiskBytes: 1, NodeConfigFile: p.NodeConfig.Path},
		HelperPreflightFile: p.HelperPreflight.Path, SmokeProfileFile: profile.Path,
		Runtime: &serviceinstall.RuntimeConfig{TrustFile: trust.Path, Capacity: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 3072}},
	}
	p = serviceinstall.SealPlan(p)
	if err := serviceinstall.ValidatePlan(p); err != nil {
		t.Fatal(err)
	}
	a := m1review.Approval{Format: 4, PlanSHA256: p.Digest, NodeID: strings.Repeat("b", 32)}

	unit := func(name, body string) m1review.Unit {
		return m1review.Unit{Name: name, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(body))), NoDropIns: true}
	}
	target := m1review.Target{
		MachineIDHash: sha, BootID: p.Snapshot.BootID, FilesystemUUID: p.Snapshot.FilesystemUUID, MountID: "42", DataDevice: 25, DataInode: 12,
		Node: unit("shapebox-node.service", p.NodeUnit), Helper: unit("shapebox-helper.service", p.HelperUnit),
		NodeID: a.NodeID, Binary: "/opt/shapebox-services/releases/" + sha + "/node-agent", AgentSHA256: sha,
		NodeConfig: "/run/credentials/shapebox-node.service/node.json", HelperConfig: "/etc/shapebox-services/helper.json",
		HostState: data + "/service-agent", BoundState: "/var/lib/shapebox-node",
	}
	body, err := os.ReadFile("../../../packaging/systemd/shapebox-control-plane.service")
	if err != nil {
		t.Fatal(err)
	}
	op := strings.Repeat("c", 32)
	service := func(pid int) m1review.RunningUnit {
		return m1review.RunningUnit{PID: pid, InvocationID: fmt.Sprintf("%032x", pid)}
	}
	r := request{Approval: a, Plan: p, Operation: op, ControlPlaneSHA256: strings.Repeat("d", 64)}
	for i := range 4 {
		s := m1review.RestartSnapshot{
			Complete: true, At: time.Duration(i+1) * time.Second, Target: target,
			ControlPlaneUnit:   unit("shapebox-control-plane.service", string(body)),
			ControlPlaneSHA256: r.ControlPlaneSHA256, NodeConfigSHA256: strings.Repeat("e", 64),
			ControlPlane: service(101), Node: service(102), Helper: service(103),
			Persistent: []m1review.VMM{{PID: 104, StartTicks: 777, Cgroup: hostruntime.DelegatedCgroupRoot + "/persistent/" + op}},
		}
		if i >= 1 {
			s.ControlPlane = service(105)
		}
		if i == 3 {
			s.Node = service(106)
		}
		r.Snapshots = append(r.Snapshots, s)
	}
	return r
}

func encode(t *testing.T, r any) []byte {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func check(t *testing.T, raw []byte, want bool, args ...string) {
	t.Helper()
	var output bytes.Buffer
	passed := run(args, bytes.NewReader(raw), &output)
	if passed != want || output.String() != fmt.Sprintf("{\"scope\":\"r2_restart_continuity\",\"passed\":%t}\n", want) {
		t.Fatal("wrong verdict or unexpected diagnostic output")
	}
}

func TestReviewInput(t *testing.T) {
	r := fixture(t)
	// Keep distinct adjacent timestamps beyond IEEE-754 integer precision.
	for i := range r.Snapshots {
		r.Snapshots[i].At = 1<<53 + time.Duration(i)
	}
	raw := encode(t, r)
	check(t, raw, true)
	// Reordered members and whitespace from another JSON producer are fine.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	pretty, err := json.MarshalIndent(fields, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	check(t, append(pretty, '\n'), true)
	check(t, raw, false, "private")
	check(t, append(bytes.Clone(raw), bytes.Repeat([]byte(" "), maxInput-len(raw))...), true)
	check(t, append(bytes.Clone(raw), bytes.Repeat([]byte(" "), maxInput+1-len(raw))...), false)
	check(t, append(bytes.Clone(raw), raw...), false)
	check(t, raw[:len(raw)-1], false)
	for name, change := range map[string][2]string{
		"missing release pin": {`"control_plane_sha256":"` + r.ControlPlaneSHA256 + `",`, ""},
		"missing CP digest":   {`"ControlPlaneSHA256":"` + r.ControlPlaneSHA256 + `",`, ""},
		"missing node digest": {`"NodeConfigSHA256":"` + r.Snapshots[0].NodeConfigSHA256 + `",`, ""},
		"duplicate operation": {`"operation":`, `"operation":"private","operation":`},
		"escaped duplicate":   {`"Restarts":0`, `"Re\u0073tarts":1,"Restarts":0`},
		"alias":               {`"Restarts":0`, `"restarts":0`},
		"missing zero":        {`,"Restarts":0`, ""},
		"null zero":           {`"Restarts":0`, `"Restarts":null`},
		"unknown field":       {`"Complete":true`, `"private":1,"Complete":true`},
		"plan alias":          {`"plan_sha256":`, `"PLAN_SHA256":`},
		"invalid unicode":     {`"Complete":true`, `"Complete":"\uD800"`},
		"overflow":            {`"StartTicks":777`, `"StartTicks":18446744073709551616`},
	} {
		t.Run(name, func(t *testing.T) {
			mutated := bytes.Replace(raw, []byte(change[0]), []byte(change[1]), 1)
			if bytes.Equal(mutated, raw) {
				t.Fatal("fixture did not change")
			}
			check(t, mutated, false)
		})
	}
}

func TestReviewMismatches(t *testing.T) {
	for name, change := range map[string]func(*request){
		"short":               func(r *request) { r.Snapshots = r.Snapshots[:3] },
		"extra":               func(r *request) { r.Snapshots = append(r.Snapshots, r.Snapshots[3]) },
		"wrong release pin":   func(r *request) { r.ControlPlaneSHA256 = r.Plan.Agent.SHA256 },
		"changed CP binary":   func(r *request) { r.Snapshots[1].ControlPlaneSHA256 = r.Plan.Agent.SHA256 },
		"changed node config": func(r *request) { r.Snapshots[3].NodeConfigSHA256 = r.Plan.NodeConfig.SHA256 },
		"approval":            func(r *request) { r.Approval.PlanSHA256 = r.Plan.Agent.SHA256 },
		"plan":                func(r *request) { r.Plan.HelperUnit += "private" },
		"operation":           func(r *request) { r.Operation = strings.Repeat("d", 32) },
		"incomplete":          func(r *request) { r.Snapshots[1].Complete = false },
		"order":               func(r *request) { r.Snapshots[1], r.Snapshots[2] = r.Snapshots[2], r.Snapshots[1] },
		"automatic restart":   func(r *request) { r.Snapshots[3].Node.Restarts++ },
		"pid reuse":           func(r *request) { r.Snapshots[3].Persistent[0].StartTicks++ },
	} {
		t.Run(name, func(t *testing.T) {
			r := fixture(t)
			change(&r)
			check(t, encode(t, r), false)
		})
	}
}

func TestMatchingMalformedDigestsRefused(t *testing.T) {
	for _, bad := range []string{"", strings.Repeat("a", 63), strings.Repeat("b", 65), strings.Repeat("C", 64), strings.Repeat("g", 64)} {
		r := fixture(t)
		r.ControlPlaneSHA256 = bad
		for i := range r.Snapshots {
			r.Snapshots[i].ControlPlaneSHA256 = bad
		}
		check(t, encode(t, r), false)

		r = fixture(t)
		for i := range r.Snapshots {
			r.Snapshots[i].NodeConfigSHA256 = bad
		}
		check(t, encode(t, r), false)
	}
}

func TestReadFailureAfterValidInput(t *testing.T) {
	raw := encode(t, fixture(t))
	source := io.MultiReader(bytes.NewReader(raw), iotest.ErrReader(io.ErrUnexpectedEOF))
	var out bytes.Buffer
	if run(nil, source, &out) || out.String() != `{"scope":"r2_restart_continuity","passed":false}`+"\n" {
		t.Fatal("partial input stream produced an unsafe verdict")
	}
}
