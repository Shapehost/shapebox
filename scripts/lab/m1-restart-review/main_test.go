package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/scripts/lab/internal/recoveryreview"
	"github.com/shapehost/shapebox/scripts/lab/m1review"
)

func helperHash(t *testing.T, p serviceinstall.Plan) string {
	t.Helper()
	raw, ok := serviceinstall.InstalledFileBytes(p, "/etc/shapebox-services/helper.json")
	if !ok {
		t.Fatal("missing installed helper configuration")
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func fixture(t *testing.T) request {
	t.Helper()
	return restartFixture(t, false)
}

func restartFixture(t *testing.T, recovery bool) request {
	const data = "/var/lib/shapebox"
	t.Helper()
	now := time.Unix(1780000000, 0).UTC()
	sha := strings.Repeat("a", 64)
	agent := installer.Artifact{Kind: "node-agent", Path: "/opt/shapebox-input/node-agent", SHA256: sha}
	pin := func(name string) serviceinstall.Pin {
		return serviceinstall.Pin{Path: "/etc/shapebox-input/" + name, SHA256: sha}
	}
	trust, profile := pin("runtime-trust.json"), pin("smoke-profile.json")
	p := serviceinstall.Plan{
		Version: 1, CreatedAt: now, AutomaticQualification: true,
		Account: serviceinstall.Account{Name: "shapebox", UID: 61002, GID: 61002, Home: "/nonexistent", Shell: "/usr/sbin/nologin"},
		Agent:   agent, NodeConfig: pin("node.json"), ServerCA: pin("server-ca.pem"), NodeCA: pin("node-ca.pem"), HelperPreflight: pin("preflight.json"), RuntimeTrust: &trust, SmokeProfile: &profile,
		Snapshot: installer.Snapshot{Status: "PreflightPassed", ObservedAt: now, DataDir: data, MachineIDHash: sha, MountID: "42", DataDevice: 25, DataInode: 12, FilesystemUUID: "c2b3c4d5-1234-4321-8123-456789012345", BootID: "a2b3c4d5-1234-4321-8123-456789012345", Artifacts: []installer.ArtifactObservation{{Kind: agent.Kind, Path: agent.Path, SHA256: sha, SizeBytes: 10}}},
	}
	p.Config = serviceinstall.Config{
		Installer:           installer.Config{EnableService: true, DataDir: data, Artifacts: []installer.Artifact{agent}, MinMemoryBytes: 1, MinDiskBytes: 1, NodeConfigFile: p.NodeConfig.Path},
		HelperPreflightFile: p.HelperPreflight.Path, SmokeProfileFile: profile.Path,
		Runtime: &serviceinstall.RuntimeConfig{TrustFile: trust.Path, Capacity: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 3072}},
	}
	p.Snapshot.Filesystem = "xfs"
	p.Snapshot.MemoryAvailableBytes, p.Snapshot.MemoryTotalBytes = 6<<30, 8<<30
	p.Snapshot.DiskAvailableBytes = 64 << 30
	if recovery {
		p.Config.RebootRecovery = &serviceinstall.RebootRecoveryConfig{
			StateDirectory: data + "/recovery-registry", AllowedParents: []string{data + "/release-n-runtime"},
		}
		p.RebootRecovery = &serviceinstall.RebootRecoveryPlan{Parents: make([]serviceinstall.InstallRecord, 1)}
		state, parent := &p.RebootRecovery.State, &p.RebootRecovery.Parents[0]
		state.Path, state.Mode, state.GID = p.Config.RebootRecovery.StateDirectory, 0700, 61002
		state.Device, state.Inode = p.Snapshot.DataDevice, 13
		state.BootID, state.FilesystemUUID = p.Snapshot.BootID, p.Snapshot.FilesystemUUID
		*parent = *state
		parent.Path, parent.Inode, parent.GID = p.Config.RebootRecovery.AllowedParents[0], 14, 0
	}
	cfg := nodeclient.Config{
		ExpectedNodeID: strings.Repeat("b", 32), ServerURL: "https://127.0.0.1:18443",
		ServerCAFile: p.ServerCA.Path, NodeCAFile: p.NodeCA.Path, TicketFile: "/etc/shapebox-input/ticket",
		StateDirectory: data + "/service-agent", HelperSocket: "/run/shapebox-helper/helper.sock",
		AutoQualification: true, RuntimeReconciliation: true, LifecycleReconciliation: true,
		ExecReconciliation: true, FileReconciliation: true, TerminalRelay: true, DesktopRelay: true,
		FileStreamRelay: true, RelayProjectPercent: 50,
	}
	source := append(encode(t, cfg), '\n')
	p.NodeConfig.SHA256 = fmt.Sprintf("%x", sha256.Sum256(source))
	p = serviceinstall.SealPlan(p)
	if err := serviceinstall.ValidatePlan(p); err != nil {
		t.Fatal(err)
	}
	a := m1review.Approval{Format: 4, PlanSHA256: p.Digest, NodeID: cfg.ExpectedNodeID}
	// Construct expected installed bytes independently of the reviewer.
	const creds = "/run/credentials/shapebox-node.service/"
	cfg.NodeCAFile, cfg.ServerCAFile, cfg.TicketFile = creds+"node-ca.pem", creds+"server-ca.pem", creds+"ticket"
	cfg.StateDirectory = "/var/lib/shapebox-node"
	installed, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}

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
	r := request{Approval: a, Plan: p, NodeConfigSource: source, Operation: op, ControlPlaneSHA256: strings.Repeat("d", 64)}
	if recovery {
		r.Recovery = &recoveryreview.Pins{StateInode: 13, ParentInode: 14}
	}
	helperDigest := helperHash(t, p)
	for i := range 4 {
		s := m1review.RestartSnapshot{
			Complete: true, At: time.Duration(i+1) * time.Second, Target: target,
			ControlPlaneUnit:   unit("shapebox-control-plane.service", string(body)),
			ControlPlaneSHA256: r.ControlPlaneSHA256,
			HelperConfigSHA256: helperDigest,
			NodeConfigSHA256:   fmt.Sprintf("%x", sha256.Sum256(installed)),
			ControlPlane:       service(101), Node: service(102), Helper: service(103),
			Persistent: []m1review.VMM{{PID: 104, StartTicks: 777, Cgroup: hostruntime.DelegatedCgroupRoot + "/persistent/" + op}},
		}
		if recovery {
			s.Recovery = *r.Recovery
			s.WorkspaceInode = 15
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
		"missing source":        {`"node_config_source":` + string(fields["node_config_source"]) + ",", ""},
		"invalid base64":        {string(fields["node_config_source"]), `"***"`},
		"missing release pin":   {`"control_plane_sha256":"` + r.ControlPlaneSHA256 + `",`, ""},
		"missing CP digest":     {`"ControlPlaneSHA256":"` + r.ControlPlaneSHA256 + `",`, ""},
		"missing node digest":   {`"NodeConfigSHA256":"` + r.Snapshots[0].NodeConfigSHA256 + `",`, ""},
		"missing helper digest": {`"HelperConfigSHA256":"` + r.Snapshots[0].HelperConfigSHA256 + `",`, ""},
		"duplicate operation":   {`"operation":`, `"operation":"private","operation":`},
		"escaped duplicate":     {`"Restarts":0`, `"Re\u0073tarts":1,"Restarts":0`},
		"alias":                 {`"Restarts":0`, `"restarts":0`},
		"missing zero":          {`,"Restarts":0`, ""},
		"null zero":             {`"Restarts":0`, `"Restarts":null`},
		"unknown field":         {`"Complete":true`, `"private":1,"Complete":true`},
		"plan alias":            {`"plan_sha256":`, `"PLAN_SHA256":`},
		"invalid unicode":       {`"Complete":true`, `"Complete":"\uD800"`},
		"overflow":              {`"StartTicks":777`, `"StartTicks":18446744073709551616`},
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

func TestInstalledConfigBinding(t *testing.T) {
	for name, change := range map[string]func(*request){
		"missing source bytes":      func(r *request) { r.NodeConfigSource = nil },
		"same JSON different bytes": func(r *request) { r.NodeConfigSource = bytes.TrimSpace(r.NodeConfigSource) },
		"substituted source": func(r *request) {
			r.NodeConfigSource = bytes.Replace(r.NodeConfigSource, []byte("/ticket"), []byte("/other-ticket"), 1)
		},
		"source hash used as installed": func(r *request) {
			for i := range r.Snapshots {
				r.Snapshots[i].NodeConfigSHA256 = r.Plan.NodeConfig.SHA256
			}
		},
		"consistent wrong installed hash": func(r *request) {
			for i := range r.Snapshots {
				r.Snapshots[i].NodeConfigSHA256 = strings.Repeat("f", 64)
			}
		},
		"consistent wrong helper hash": func(r *request) {
			for i := range r.Snapshots {
				r.Snapshots[i].HelperConfigSHA256 = strings.Repeat("f", 64)
			}
		},
		"approval and observations disagree with source": func(r *request) {
			r.Approval.NodeID = strings.Repeat("e", 32)
			for i := range r.Snapshots {
				r.Snapshots[i].Target.NodeID = r.Approval.NodeID
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := fixture(t)
			change(&r)
			check(t, encode(t, r), false)
		})
	}
}

func TestPinnedSourceMustBeUnambiguous(t *testing.T) {
	// Reseal so the digest check alone cannot account for these refusals.
	for name, change := range map[string]func([]byte) []byte{
		"duplicate": func(b []byte) []byte { return bytes.Replace(b, []byte("{"), []byte(`{"expected_node_id":"other",`), 1) },
		"alias": func(b []byte) []byte {
			return bytes.Replace(b, []byte("expected_node_id"), []byte("EXPECTED_NODE_ID"), 1)
		},
		"too large":       func(b []byte) []byte { return append(b, bytes.Repeat([]byte(" "), 16385-len(b))...) },
		"wrong server CA": func(b []byte) []byte { return bytes.Replace(b, []byte("/server-ca.pem"), []byte("/other.pem"), 1) },
	} {
		t.Run(name, func(t *testing.T) {
			r := fixture(t)
			r.NodeConfigSource = change(r.NodeConfigSource)
			r.Plan.NodeConfig.SHA256 = fmt.Sprintf("%x", sha256.Sum256(r.NodeConfigSource))
			r.Plan = serviceinstall.SealPlan(r.Plan)
			r.Approval.PlanSHA256 = r.Plan.Digest
			for i := range r.Snapshots {
				r.Snapshots[i].HelperConfigSHA256 = helperHash(t, r.Plan)
			}
			if err := serviceinstall.ValidatePlan(r.Plan); err != nil {
				t.Fatal(err)
			}
			check(t, encode(t, r), false)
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

func TestRestartRecoveryApproval(t *testing.T) {
	r := restartFixture(t, true)
	check(t, encode(t, r), true)
	for name, change := range map[string]func(*request){
		"missing workspace":      func(r *request) { r.Snapshots[0].WorkspaceInode = 0 },
		"workspace substitution": func(r *request) { r.Snapshots[2].WorkspaceInode++ },
		"workspace alias": func(r *request) {
			for i := range r.Snapshots {
				r.Snapshots[i].WorkspaceInode = r.Recovery.StateInode
			}
		},
		"missing approval":          func(r *request) { r.Recovery = nil },
		"wrong state":               func(r *request) { r.Recovery.StateInode = 19 },
		"wrong parent":              func(r *request) { r.Recovery.ParentInode++ },
		"missing first observation": func(r *request) { r.Snapshots[0].Recovery = recoveryreview.Pins{} },
		"changed last observation":  func(r *request) { r.Snapshots[3].Recovery.ParentInode++ },
		"all agree against sealed plan": func(r *request) {
			r.Recovery.ParentInode++
			for i := range r.Snapshots {
				r.Snapshots[i].Recovery = *r.Recovery
			}
		},
		"no evidence for recovery plan": func(r *request) {
			r.Recovery = nil
			for i := range r.Snapshots {
				r.Snapshots[i].Recovery = recoveryreview.Pins{}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := restartFixture(t, true)
			change(&r)
			check(t, encode(t, r), false)
		})
	}
	ordinary := fixture(t)
	ordinary.Recovery = r.Recovery
	check(t, encode(t, ordinary), false)
	ordinary.Recovery = &recoveryreview.Pins{}
	check(t, encode(t, ordinary), false)
	for _, value := range []string{"null", "{}"} {
		check(t, bytes.Replace(encode(t, ordinary), encode(t, ordinary.Recovery), []byte(value), 1), false)
	}
}

// Both lab tools must agree on the very same sealed plan, including its
// on-disk encoding. The synthetic pins here are not independent evidence.
func TestRestartPlanVerifierCompatibility(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "release-plan-review")
	if output, err := exec.Command("go", "build", "-o", binary, "../release-plan-review").CombinedOutput(); err != nil {
		t.Fatalf("build verifier: %v %s", err, output)
	}
	for _, recovery := range []bool{false, true} {
		r := restartFixture(t, recovery)
		p := r.Plan
		raw, err := json.MarshalIndent(p, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		input := map[string]any{
			"plan": append(raw, '\n'), "config": p.Config, "snapshot": p.Snapshot,
			"pins": map[string]string{
				"node_sha256": p.NodeConfig.SHA256, "preflight_sha256": p.HelperPreflight.SHA256,
				"runtime_trust_sha256": p.RuntimeTrust.SHA256, "smoke_profile_sha256": p.SmokeProfile.SHA256,
				"server_ca_sha256": p.ServerCA.SHA256, "node_ca_sha256": p.NodeCA.SHA256,
			},
		}
		if recovery {
			input["recovery"] = r.Recovery
		}
		cmd := exec.Command(binary)
		cmd.Stdin = bytes.NewReader(encode(t, input))
		if out, err := cmd.Output(); err != nil || string(out) != r.Approval.PlanSHA256+"\n" {
			t.Fatalf("release plan verifier disagrees with restart approval (recovery=%t): %v", recovery, err)
		}
		check(t, encode(t, r), true)
	}
}
