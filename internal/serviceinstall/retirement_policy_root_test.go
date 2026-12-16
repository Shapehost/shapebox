//go:build linux

package serviceinstall

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/localhelper"
)

// These tests write the installation's fixed host paths (/etc/shapebox-
// services, /opt/shapebox-services, /etc/systemd/system, /run/shapebox-
// helper, /var/lib/shapebox-node). They run only as root inside a
// disposable container that names itself, and refuse any pre-existing path.
const rootTestGate = "SHAPEBOX_SERVICEINSTALL_ROOT_TEST"

func requireDisposableRoot(t *testing.T, owned ...string) {
	t.Helper()
	if os.Getenv(rootTestGate) != "disposable-container" || os.Geteuid() != 0 {
		t.Skip("requires " + rootTestGate + "=disposable-container as root")
	}
	if _, e := os.Lstat("/.dockerenv"); e != nil {
		t.Fatal("refusing host paths outside a container")
	}
	for _, path := range owned {
		if _, e := os.Lstat(path); !os.IsNotExist(e) {
			t.Fatal("refusing pre-existing path", path)
		}
		t.Cleanup(func() { os.RemoveAll(path) })
	}
}

func mustWrite(t *testing.T, path string, b []byte, mode os.FileMode) {
	t.Helper()
	if e := os.MkdirAll(filepath.Dir(path), 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(path, b, mode); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(path, mode); e != nil {
		t.Fatal(e)
	}
}

// TestRetirementPolicyInstallerNoWiderThanHelper is the differential check:
// every plan ValidatePlan accepts yields a helper.json that the helper's own
// LoadConfig accepts, and every helper-accepted policy the installer refuses
// is one of the deliberate narrowings (version 1, or a historical helper
// other than the installed agent at its release path).
func TestRetirementPolicyInstallerNoWiderThanHelper(t *testing.T) {
	requireDisposableRoot(t, configRoot, "/run/shapebox-helper")
	if e := os.Mkdir(configRoot, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.MkdirAll("/run/shapebox-helper", 0750); e != nil {
		t.Fatal(e)
	}
	os.Chmod("/run/shapebox-helper", 0750)
	for _, f := range []string{"preflight.json", "runtime-trust.json", "smoke-profile.json"} {
		mustWrite(t, configRoot+"/"+f, []byte("{}"), 0600)
	}
	helperPath := configRoot + "/helper.json"

	contexts := map[string]func(*Plan){
		"m5-shape": func(*Plan) {},
		"no-envelope": func(p *Plan) {
			p.Config.ResourceEnvelope = false
		},
		"envelope-without-reserve": func(p *Plan) {
			p.Config.Runtime.QualificationReserve, p.AutomaticQualification = nil, false
		},
		"runtime-without-envelope-or-reserve": func(p *Plan) {
			p.Config.ResourceEnvelope, p.Config.ResourcePolicy = false, nil
			p.Config.Runtime.QualificationReserve, p.AutomaticQualification = nil, false
		},
		"smoke-only": func(p *Plan) {
			p.Config.Runtime, p.RuntimeTrust, p.Config.ResourceEnvelope, p.Config.ResourcePolicy, p.AutomaticQualification = nil, nil, false, nil, false
		},
		"nothing": func(p *Plan) {
			p.Config.Runtime, p.RuntimeTrust, p.Config.ResourceEnvelope, p.Config.ResourcePolicy, p.AutomaticQualification = nil, nil, false, nil, false
			p.SmokeProfile, p.Config.SmokeProfileFile = nil, ""
		},
	}
	agent := envelopeFixture().Agent.SHA256
	other := strings.Repeat("f", 64)
	installed := releaseRoot + "/releases/" + agent + "/node-agent"
	shas := []string{agent, other, strings.ToUpper(agent), agent[:63], ""}
	provenances := []string{"", strings.Repeat("e", 64), "x"}
	paths := []string{installed, releaseRoot + "/releases/" + other + "/node-agent", "/opt/source/node-agent", releaseRoot + "/releases/../releases/" + agent + "/node-agent", "node-agent", installed + "/", ""}
	contracts := []string{"current-qualified-helper-before-start-v1", "prepare-ownership-before-start-v1", "", "other"}
	accepted, narrowed := 0, 0
	for name, shape := range contexts {
		base := envelopeFixture()
		shape(&base)
		if e := ValidatePlan(sealFixture(base)); e != nil {
			t.Fatal("context invalid without a policy", name, e)
		}
		for _, version := range []int{0, 1, 2, 3} {
			for _, sha := range shas {
				for _, prov := range provenances {
					for _, path := range paths {
						for _, contract := range contracts {
							r := hostruntime.CheckpointResumeRetirementPolicy{Version: version, HistoricalHelperSHA256: sha, HistoricalProvenanceSHA256: prov, HistoricalHelperPath: path, Contract: contract}
							p := base
							p.Config.ResumeRetirementPolicy = &r
							p = sealFixture(p)
							installerOK := ValidatePlan(p) == nil
							mustWrite(t, helperPath, helperConfigBytes(p), 0600)
							_, he := localhelper.LoadConfig(helperPath)
							helperOK := he == nil
							if installerOK && !helperOK {
								t.Fatalf("%s %+v: installer accepted, helper refused: %v", name, r, he)
							}
							if installerOK {
								accepted++
							}
							if helperOK && !installerOK {
								if r.Version != 1 && r.HistoricalHelperSHA256 == agent && r.HistoricalHelperPath == installed {
									t.Fatalf("%s %+v: installer refused a policy the helper accepts for this agent", name, r)
								}
								narrowed++
							}
						}
					}
				}
			}
		}
	}
	// Exactly the one canonical version-2 policy, in the M5 shape.
	t.Logf("installer accepted %d, deliberately narrowed %d helper-accepted policies", accepted, narrowed)
	if accepted != 1 || narrowed == 0 {
		t.Fatalf("accepted=%d narrowed=%d", accepted, narrowed)
	}
}

// rootReplayFixture builds a retirement-policy plan whose pins match real
// bytes and lays out the installation exactly as Apply leaves it, with the
// receipt built by the same recordPath and readBackRetirementPolicy calls.
type rootReplayFixture struct {
	plan    Plan
	done    completion
	journal string
	state   string
}

func newRootReplayFixture(t *testing.T, withPolicy bool) rootReplayFixture {
	t.Helper()
	agentBytes := []byte("#!/bin/false\n")
	serverCA, nodeCA, trust := []byte("server-ca"), []byte("node-ca"), []byte(`{"node_id":"n"}`)
	p := envelopeFixture()
	a := installer.Artifact{Kind: "node-agent", Path: p.Agent.Path, SHA256: hash(agentBytes)}
	p.Agent, p.Config.Installer.Artifacts = a, []installer.Artifact{a}
	p.Snapshot.Artifacts = []installer.ArtifactObservation{{Kind: a.Kind, Path: a.Path, SHA256: a.SHA256, SizeBytes: int64(len(agentBytes))}}
	p.ServerCA.SHA256, p.NodeCA.SHA256, p.RuntimeTrust.SHA256 = hash(serverCA), hash(nodeCA), hash(trust)
	if withPolicy {
		p.Config.ResumeRetirementPolicy = &hostruntime.CheckpointResumeRetirementPolicy{Version: 2, HistoricalHelperSHA256: a.SHA256, HistoricalHelperPath: installedAgentPath(p), Contract: "current-qualified-helper-before-start-v1"}
	}
	p = sealFixture(p)
	if e := ValidatePlan(p); e != nil {
		t.Fatal(e)
	}
	data := p.Config.Installer.DataDir
	f := rootReplayFixture{plan: p, journal: filepath.Join(data, "service-install"), state: filepath.Join(data, "service-agent")}
	for _, d := range []string{data, f.journal, configRoot, "/var/lib/shapebox-node"} {
		if e := os.MkdirAll(d, 0700); e != nil {
			t.Fatal(e)
		}
		os.Chmod(d, 0700)
	}
	if e := os.Mkdir(f.state, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Chown(f.state, int(UID), int(GID)); e != nil {
		t.Fatal(e)
	}
	content := map[string][]byte{
		installedAgentPath(p):              agentBytes,
		configRoot + "/node.json":          []byte("{}"),
		configRoot + "/ticket":             []byte("ticket"),
		configRoot + "/server-ca.pem":      serverCA,
		configRoot + "/node-ca.pem":        nodeCA,
		configRoot + "/preflight.json":     []byte("{}"),
		configRoot + "/helper.json":        helperConfigBytes(p),
		configRoot + "/smoke-profile.json": []byte("{}"),
		configRoot + "/runtime-trust.json": trust,
		unitPath(nodeUnitName):             []byte(p.NodeUnit),
		unitPath(helperUnitName):           []byte(p.HelperUnit),
	}
	if len(content) != len(expectedInstalledFiles(p)) {
		t.Fatal("fixture file set differs from the installed set")
	}
	var files []inputFile
	for path := range expectedInstalledFiles(p) {
		mode := os.FileMode(0600)
		switch path {
		case installedAgentPath(p):
			mode = 0555
		case unitPath(nodeUnitName), unitPath(helperUnitName):
			mode = 0644
		}
		if e := os.MkdirAll(filepath.Dir(path), 0755); e != nil {
			t.Fatal(e)
		}
		files = append(files, inputFile{path, content[path], mode, path == configRoot+"/ticket"})
	}
	// Apply's own write-and-record step, including the policy read-back.
	done, e := writeInstalledFiles(context.Background(), p, files)
	if e != nil {
		t.Fatal(e)
	}
	f.done = done
	if f.done.State, e = recordPath(f.state, 0700, true); e != nil {
		t.Fatal(e)
	}
	if f.done.MountTarget, e = recordPath("/var/lib/shapebox-node", 0700, true); e != nil {
		t.Fatal(e)
	}
	intent, _ := json.Marshal(struct {
		Version    int    `json:"version"`
		PlanDigest string `json:"plan_sha256"`
		UID        uint32 `json:"uid"`
		GID        uint32 `json:"gid"`
	}{1, p.Digest, UID, GID})
	mustWrite(t, filepath.Join(f.journal, "intent.json"), intent, 0600)
	f.writeReceipt(t, f.done)
	return f
}

// TestRetirementPolicyApplyReadBackOnHost covers Apply's write step: the
// receipt carries the policy read from the written helper.json, and a
// helper.json without the planned policy stops the install before any unit.
func TestRetirementPolicyApplyReadBackOnHost(t *testing.T) {
	requireDisposableRoot(t, configRoot)
	if e := os.Mkdir(configRoot, 0700); e != nil {
		t.Fatal(e)
	}
	p := retirementFixture()
	helperPath := configRoot + "/helper.json"
	if _, e := writeInstalledFiles(context.Background(), p, []inputFile{{helperPath, helperConfigBytes(envelopeFixture()), 0600, false}}); e == nil {
		t.Fatal("helper.json without the planned policy accepted")
	}
	os.Remove(helperPath)
	done, e := writeInstalledFiles(context.Background(), p, []inputFile{{helperPath, helperConfigBytes(p), 0600, false}})
	if e != nil || !reflect.DeepEqual(done.ResumeRetirementPolicy, p.Config.ResumeRetirementPolicy) || len(done.Files) != 1 || done.Files[0].SHA256 != hash(helperConfigBytes(p)) {
		t.Fatal("receipt did not record the read-back policy", e)
	}
	// Without a policy the receipt has no policy and helper.json is not read.
	os.Remove(helperPath)
	done, e = writeInstalledFiles(context.Background(), envelopeFixture(), []inputFile{{helperPath, []byte("not json"), 0600, false}})
	if e != nil || done.ResumeRetirementPolicy != nil {
		t.Fatal("install without policy changed", e)
	}
}

func (f rootReplayFixture) writeReceipt(t *testing.T, done completion) {
	t.Helper()
	b, _ := json.Marshal(done)
	mustWrite(t, filepath.Join(f.journal, "complete.json"), b, 0600)
}

// replayToServices runs the real replay with a deadline that expires in the
// service health wait (there is no systemd here): reaching it means every
// receipt and file check passed.
func (f rootReplayFixture) replayToServices(t *testing.T) (Result, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	return replay(ctx, f.plan, f.journal, f.state)
}

func rootReplayPaths(p Plan) []string {
	return []string{p.Config.Installer.DataDir, configRoot, releaseRoot, "/var/lib/shapebox-node", unitPath(nodeUnitName), unitPath(helperUnitName)}
}

// The fixture writes the original split installer's v1 struct directly.
// Exercise replay with all other installed bytes and ownership intact.
func (f rootReplayFixture) checkIntentReplay(t *testing.T) {
	t.Helper()
	path := filepath.Join(f.journal, "intent.json")
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != string(installIntentBytes(f.plan)) {
		t.Fatal("original v1 writer and current writer disagree", err)
	}
	for name, changed := range map[string]string{
		"duplicate uid":    strings.Replace(string(raw), `"uid":`, `"uid":0,"uid":`, 1),
		"case alias":       strings.Replace(string(raw), `"version"`, `"Version"`, 1),
		"trailing newline": string(raw) + "\n",
		"other plan":       string(installIntentBytes(Plan{Digest: strings.Repeat("a", 64)})),
	} {
		t.Run(name, func(t *testing.T) {
			mustWrite(t, path, []byte(changed), 0600)
			result, err := f.replayToServices(t)
			if !errors.Is(err, ErrRecoveryRequired) || result.Replayed || result.Status != "Incomplete" {
				t.Fatalf("changed intent reached service health: %v %+v", err, result)
			}
			if after, err := os.ReadFile(path); err != nil || string(after) != changed {
				t.Fatal("refusal changed the intent", err)
			}
		})
	}
	// The caller replays the original journal through the health boundary.
	mustWrite(t, path, raw, 0600)
}

func TestRetirementPolicyReplayOnHost(t *testing.T) {
	requireDisposableRoot(t, rootReplayPaths(envelopeFixture())...)
	f := newRootReplayFixture(t, true)
	f.checkIntentReplay(t)
	p := f.plan
	reached := func(name string) {
		t.Helper()
		result, e := f.replayToServices(t)
		if errors.Is(e, ErrRecoveryRequired) || !result.Replayed || !reflect.DeepEqual(result.ResumeRetirementPolicy, p.Config.ResumeRetirementPolicy) {
			t.Fatalf("%s: replay did not reach service health with the receipt policy: %v %+v", name, e, result)
		}
	}
	refused := func(name string) {
		t.Helper()
		result, e := f.replayToServices(t)
		if !errors.Is(e, ErrRecoveryRequired) || result.Replayed {
			t.Fatalf("%s: drift not refused before services: %v", name, e)
		}
	}
	reached("installed")

	// Receipt policy drift: absent, or another historical helper.
	drift := f.done
	drift.ResumeRetirementPolicy = nil
	f.writeReceipt(t, drift)
	refused("receipt-without-policy")
	other := *p.Config.ResumeRetirementPolicy
	other.HistoricalHelperSHA256 = strings.Repeat("f", 64)
	drift.ResumeRetirementPolicy = &other
	f.writeReceipt(t, drift)
	refused("receipt-other-policy")
	f.writeReceipt(t, f.done)
	reached("receipt-restored")

	// helper.json rewritten, keeping the retirement policy but dropping the
	// resource policy it requires, with the receipt's file hash updated to
	// match: only the generated-bytes binding refuses it.
	var cfg map[string]any
	helperPath := configRoot + "/helper.json"
	original := helperConfigBytes(p)
	if e := json.Unmarshal(original, &cfg); e != nil {
		t.Fatal(e)
	}
	delete(cfg, "resource_policy")
	edited, _ := json.MarshalIndent(cfg, "", "  ")
	if e := os.WriteFile(helperPath, edited, 0600); e != nil {
		t.Fatal(e)
	}
	if got, e := readBackRetirementPolicy(p, helperPath); e != nil || !reflect.DeepEqual(got, p.Config.ResumeRetirementPolicy) {
		t.Fatal("edited helper.json must still carry the policy", e)
	}
	rehashed := f.done
	rehashed.Files = append([]record(nil), f.done.Files...)
	for i := range rehashed.Files {
		if rehashed.Files[i].Path == helperPath {
			rehashed.Files[i].SHA256 = hash(edited)
		}
	}
	f.writeReceipt(t, rehashed)
	refused("helper-json-rehashed")
	// The same edit without the receipt change is caught by the file record.
	f.writeReceipt(t, f.done)
	refused("helper-json-edited")
	if e := os.WriteFile(helperPath, original, 0600); e != nil {
		t.Fatal(e)
	}
	reached("helper-json-restored")
}

func TestRetirementPolicyLegacyReplayOnHost(t *testing.T) {
	requireDisposableRoot(t, rootReplayPaths(envelopeFixture())...)
	f := newRootReplayFixture(t, false)
	f.checkIntentReplay(t)
	if result, e := f.replayToServices(t); errors.Is(e, ErrRecoveryRequired) || !result.Replayed || result.ResumeRetirementPolicy != nil {
		t.Fatal("legacy install no longer replays", e)
	}
	// An earlier installer's helper.json bytes (here: different whitespace)
	// stay accepted: without the policy, helper.json is not bound to bytes.
	helperPath := configRoot + "/helper.json"
	var cfg map[string]any
	json.Unmarshal(helperConfigBytes(f.plan), &cfg)
	compact, _ := json.Marshal(cfg)
	if e := os.WriteFile(helperPath, compact, 0600); e != nil {
		t.Fatal(e)
	}
	rehashed := f.done
	rehashed.Files = append([]record(nil), f.done.Files...)
	for i := range rehashed.Files {
		if rehashed.Files[i].Path == helperPath {
			rehashed.Files[i].SHA256 = hash(compact)
		}
	}
	f.writeReceipt(t, rehashed)
	if result, e := f.replayToServices(t); errors.Is(e, ErrRecoveryRequired) || !result.Replayed {
		t.Fatal("legacy helper.json bytes newly bound on replay", e)
	}
	// A receipt that claims a policy the plan does not have is refused.
	r := hostruntime.CheckpointResumeRetirementPolicy{Version: 2, HistoricalHelperSHA256: f.plan.Agent.SHA256, HistoricalHelperPath: installedAgentPath(f.plan), Contract: "current-qualified-helper-before-start-v1"}
	rehashed.ResumeRetirementPolicy = &r
	f.writeReceipt(t, rehashed)
	if _, e := f.replayToServices(t); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("receipt policy accepted for a plan without one", e)
	}
}
