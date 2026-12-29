package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/release"
)

func candidateHash(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func candidateArgs(t *testing.T, files []receiptFile, floor string) ([]string, release.Manifest) {
	t.Helper()
	args, m := signedReceiptRelease(t, files)
	raw, err := release.Canonical(m)
	if err != nil {
		t.Fatal(err)
	}
	args[0] = "verify-upgrade-candidate"
	return append(args, "--expected-source-commit", m.SourceCommit, "--expected-archive-sha256", m.Archive.SHA256,
		"--expected-manifest-sha256", candidateHash(raw), "--cp-release", m.Version,
		"--cp-schema-version", "75", "--min-security-epoch", floor), m
}

func TestReleaseUpgradeCandidate(t *testing.T) {
	agent := receiptFile{"bin/node-agent", 0755, []byte("node agent\n")}
	compat := receiptFile{release.CompatPath, 0644, compatV2Record(t, 2)}
	args, m := candidateArgs(t, []receiptFile{agent, compat}, "1")
	sig, err := os.ReadFile(args[slices.Index(args, "--signature")+1])
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"operation": "verify-upgrade-candidate", "version": m.Version, "source_commit": m.SourceCommit, "key_id": m.KeyID,
		"manifest_sha256":  args[slices.Index(args, "--expected-manifest-sha256")+1],
		"signature_sha256": candidateHash(sig), "archive_sha256": m.Archive.SHA256, "compat_sha256": candidateHash(compat.data),
		"security_epoch": float64(2), "min_security_epoch": float64(1),
		"cp_release": m.Version, "cp_schema_version": float64(75), "cp_min_schema_version": float64(75),
		"node_agent_sha256": candidateHash(agent.data), "node_agent_size": float64(len(agent.data)),
	}
	for _, current := range []string{m.Version, "v1.3.0"} {
		a := slices.Clone(args)
		if current != m.Version {
			a[slices.Index(a, "--cp-release")+1] = current
			a = append(a, "--previous-release", m.Version)
			want["cp_release"], want["previous_release"] = current, m.Version
		}
		var out bytes.Buffer
		if err := run(append([]string{"release"}, a...), &out); err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if json.Unmarshal(out.Bytes(), &got) != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("unexpected candidate receipt: %s", out.Bytes())
		}
	}
	for _, record := range [][]byte{compatV1Record(t), compatV2Record(t, 0)} {
		a, _ := candidateArgs(t, []receiptFile{agent, {release.CompatPath, 0644, record}}, "1")
		if err := refuseCandidate(t, a); !errors.Is(err, release.ErrBelowSecurityFloor) {
			t.Fatal(err)
		}
	}
	if err := releaseCommand(args, recoveryBrokenWriter{}); err == nil || !strings.Contains(err.Error(), "receipt could not be written") {
		t.Fatalf("receipt write failure lost: %v", err)
	}
	// The issuer also allows a v1 compatibility record at an explicit zero floor.
	args, _ = candidateArgs(t, []receiptFile{agent, {release.CompatPath, 0644, compatV1Record(t)}}, "0")
	var out bytes.Buffer
	if err := releaseCommand(args, &out); err != nil || !strings.Contains(out.String(), `"security_epoch":0,"min_security_epoch":0`) {
		t.Fatalf("explicit epoch zero: %v %s", err, &out)
	}
}

func refuseCandidate(t *testing.T, args []string) error {
	t.Helper()
	var out bytes.Buffer
	err := releaseCommand(args, &out)
	if err == nil || out.Len() != 0 {
		t.Fatalf("candidate comparison returned %v with output %q", err, out.String())
	}
	return err
}

func TestReleaseUpgradeCandidatePins(t *testing.T) {
	files := []receiptFile{{"bin/node-agent", 0755, []byte("node")}, {release.CompatPath, 0644, compatV2Record(t, 2)}}
	args, _ := candidateArgs(t, files, "2")
	other, _ := candidateArgs(t, files, "2")
	for i := 1; i < len(args); i += 2 {
		t.Run(args[i], func(t *testing.T) {
			refuseCandidate(t, slices.Delete(slices.Clone(args), i, i+2))
			refuseCandidate(t, append(slices.Clone(args), args[i], args[i+1]))
			a := slices.Clone(args)
			a[i+1] = ""
			refuseCandidate(t, a)
		})
	}
	for _, change := range [][2]string{
		{"--expected-source-commit", strings.Repeat("b", 40)},
		{"--expected-archive-sha256", strings.Repeat("b", 64)},
		{"--expected-manifest-sha256", strings.Repeat("b", 64)},
		{"--expected-manifest-sha256", strings.Repeat("A", 64)},
		{"--expected-manifest-sha256", strings.Repeat("a", 63)},
		{"--trusted-key", other[slices.Index(other, "--trusted-key")+1]},
		{"--cp-schema-version", "0"}, {"--cp-schema-version", "74"}, {"--cp-schema-version", "075"}, {"--cp-schema-version", "10000"},
		{"--min-security-epoch", "65536"}, {"--min-security-epoch", "02"},
		{"--cp-release", "v1.3.0"}, {"--os", "darwin"}, {"--arch", "arm64"},
	} {
		a := slices.Clone(args)
		a[slices.Index(a, change[0])+1] = change[1]
		refuseCandidate(t, a)
	}
	for _, extra := range [][]string{
		{"--previous-release", "v1.2.3+other"}, {"--previous-release", "v1.2.4"}, {"--previous-release", "invalid"},
		{"--previous-release", "v1.2.2", "--previous-release", "v1.2.1"},
		{"--destination", "/unused"}, {"--metadata-dir", "/unused"}, {"unexpected"},
	} {
		refuseCandidate(t, append(slices.Clone(args), extra...))
	}
	args[slices.Index(args, "--min-security-epoch")+1] = "3"
	if err := refuseCandidate(t, args); !errors.Is(err, release.ErrBelowSecurityFloor) {
		t.Fatal(err)
	}
	args[slices.Index(args, "--min-security-epoch")+1] = "2"
	if err := os.WriteFile(args[slices.Index(args, "--archive")+1], []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	refuseCandidate(t, args)
}

func TestReleaseUpgradeCandidateStandaloneOnly(t *testing.T) {
	agent := receiptFile{"bin/node-agent", 0755, []byte("node")}
	compat := receiptFile{release.CompatPath, 0644, compatV2Record(t, 2)}
	legacy := bytes.Replace(compat.data, []byte(`"preflight_digest_version":2`), []byte(`"preflight_digest_version":1`), 1)
	for name, files := range map[string][]receiptFile{
		"no compat":        {agent},
		"legacy preflight": {agent, {release.CompatPath, 0644, legacy}},
		"missing agent":    {{"bin/shapebox", 0755, agent.data}, compat},
		"empty agent":      {{agent.path, 0755, nil}, compat},
		"nonexecutable":    {{agent.path, 0644, agent.data}, compat},
	} {
		t.Run(name, func(t *testing.T) {
			args, m := candidateArgs(t, files, "0")
			value := func(name string) string { return args[slices.Index(args, name)+1] }
			pub, err := release.ReadTrustedKey(value("--trusted-key"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := release.Verify(t.Context(), value("--manifest"), value("--signature"), value("--archive"), pub, release.Expectation{Version: m.Version, OS: m.OS, Arch: m.Arch}); err != nil {
				t.Fatalf("standalone release invalid: %v", err)
			}
			refuseCandidate(t, args)
		})
	}
}
