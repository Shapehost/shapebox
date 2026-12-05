package hostruntime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// firecrackerAPISerializationPin is testdata/firecracker-api-serialization.json:
// the S0(a) pin of the assumption that an Inspect answered after a cut
// snapshot create means the create has finished
// (docs/design/checkpoint-post-pause-recovery.md §3.1).
type firecrackerAPISerializationPin struct {
	Version                 int    `json:"version"`
	Assumption              string `json:"assumption"`
	Design                  string `json:"design"`
	FirecrackerVersion      string `json:"firecracker_version"`
	FirecrackerBinarySHA256 string `json:"firecracker_binary_sha256"`
	FirecrackerBinarySource string `json:"firecracker_binary_source"`
	SourceEvidence          []struct {
		Path   string `json:"path"`
		Tag    string `json:"tag"`
		SHA256 string `json:"sha256"`
		Lines  string `json:"lines"`
		Reads  string `json:"reads"`
	} `json:"source_evidence"`
	Proven   string `json:"proven"`
	Inferred string `json:"inferred"`
}

func readFirecrackerAPISerializationPin(t *testing.T) firecrackerAPISerializationPin {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "firecracker-api-serialization.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pin firecrackerAPISerializationPin
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if err = d.Decode(&pin); err != nil {
		t.Fatal(err)
	}
	if pin.Version != 1 || pin.FirecrackerVersion == "" || !digestPattern.MatchString(pin.FirecrackerBinarySHA256) || len(pin.SourceEvidence) < 3 || pin.Proven == "" || pin.Inferred == "" {
		t.Fatalf("incomplete pin %+v", pin)
	}
	for _, e := range pin.SourceEvidence {
		if e.Tag != "v"+pin.FirecrackerVersion || !digestPattern.MatchString(e.SHA256) || e.Path == "" || e.Lines == "" || e.Reads == "" {
			t.Fatalf("source evidence %+v is not for v%s", e, pin.FirecrackerVersion)
		}
	}
	return pin
}

// TestFirecrackerAPISerializationPin fails when the Firecracker the helper
// accepts changes and the S0(a) pin does not: the binary digest of
// validateProfile and ObserveHostStack, every VMMVersion the runtime and the
// checkpoint paths require, and the --version text checkpoint compatibility
// expects must all be the pinned release. A Firecracker upgrade must re-pin
// the serialization assumption (re-read the source, rerun
// TestFirecrackerInspectWaitsForCutSnapshot on the new binary) before it
// changes any of them.
//
// It proves only that consistency. The assumption itself is inferred from the
// v1.16.0 source; see the pin's "proven" and "inferred" fields.
func TestFirecrackerAPISerializationPin(t *testing.T) {
	pin := readFirecrackerAPISerializationPin(t)
	reupgrade := "Firecracker changed: re-pin the API serialization assumption of docs/design/checkpoint-post-pause-recovery.md S0(a) in testdata/firecracker-api-serialization.json first"
	if firecrackerSHA != pin.FirecrackerBinarySHA256 {
		t.Fatalf("%s (helper binary pin %s, serialization pin %s)", reupgrade, firecrackerSHA, pin.FirecrackerBinarySHA256)
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	vmmVersion := regexp.MustCompile(`VMMVersion\s*!=\s*"([^"]*)"`)
	versionText := regexp.MustCompile(`name \+ " v([0-9][^"]*)"`)
	found := map[string]int{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, re := range []*regexp.Regexp{vmmVersion, versionText} {
			for _, m := range re.FindAllStringSubmatch(string(raw), -1) {
				found[name]++
				if m[1] != pin.FirecrackerVersion {
					t.Errorf("%s: %s requires Firecracker %q, the serialization pin is %q. %s", name, m[0], m[1], pin.FirecrackerVersion, reupgrade)
				}
			}
		}
	}
	// The runtime Inspect, the paused check, the runner and the --version
	// check: losing one means the scan no longer sees what the helper
	// accepts.
	for _, name := range []string{"persistent_linux.go", "checkpoint_backend_linux.go", "runner_linux.go"} {
		if found[name] == 0 {
			t.Errorf("%s: no Firecracker version requirement found; update this scan", name)
		}
	}
	if found["checkpoint_backend_linux.go"] < 2 {
		t.Errorf("checkpoint_backend_linux.go: want the paused check and the --version check, found %d", found["checkpoint_backend_linux.go"])
	}
}
