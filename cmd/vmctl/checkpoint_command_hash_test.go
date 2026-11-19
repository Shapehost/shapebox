package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/transitiontest/admissiontest"
	"github.com/ccycv/agents-cloud/internal/userclient"
)

func writeAdmission(t *testing.T, dir, name string, raw []byte, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if e := os.WriteFile(p, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(p, mode); e != nil {
		t.Fatal(e)
	}
	return p
}

func TestCheckpointCommandHashCLIPrintsGoldenSelection(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := t.TempDir()
	for _, c := range admissiontest.Cases() {
		p := writeAdmission(t, dir, c.Kind+".json", c.Body, 0644)
		var out bytes.Buffer
		if e := run([]string{"checkpoint", "command-hash", "--kind", c.Kind, "--input-file", p}, &out); e != nil {
			t.Fatal(c.Kind, e)
		}
		d := json.NewDecoder(bytes.NewReader(out.Bytes()))
		d.DisallowUnknownFields()
		var got userclient.CommandHash
		if e := d.Decode(&got); e != nil {
			t.Fatal(e)
		}
		want := userclient.CommandHash{Version: 1, Kind: c.Kind, NodeCommand: c.NodeCommand, Phase: c.Phase, OperationID: c.OperationID, CheckpointID: c.CheckpointID, NodeID: c.NodeID, CommandSHA256: c.CommandSHA256}
		if got != want || !strings.HasSuffix(out.String(), "}\n") || strings.Count(out.String(), "\n") != 1 {
			t.Fatalf("%s: %s", c.Kind, out.String())
		}
	}
	// Offline: no profile, state directory or other file is created.
	if entries, e := os.ReadDir(home); e != nil || len(entries) != 0 {
		t.Fatal("command-hash touched the operator profile", entries, e)
	}
}

func TestCheckpointCommandHashCLIRefusesUnsafeInput(t *testing.T) {
	c := admissiontest.Cases()[0]
	dir := t.TempDir()
	good := writeAdmission(t, dir, "good.json", c.Body, 0600)
	link := filepath.Join(dir, "link.json")
	if e := os.Symlink(good, link); e != nil {
		t.Fatal(e)
	}
	hard := writeAdmission(t, dir, "hard.json", c.Body, 0600)
	if e := os.Link(hard, filepath.Join(dir, "hard2.json")); e != nil {
		t.Fatal(e)
	}
	writable := writeAdmission(t, dir, "writable.json", c.Body, 0620)
	other := writeAdmission(t, dir, "other.json", c.Body, 0602)
	empty := writeAdmission(t, dir, "empty.json", nil, 0600)
	// The user client's 2 MiB response bound plus the printed newline.
	const bound = 2<<20 + 1
	large := writeAdmission(t, dir, "large.json", append(bytes.Repeat([]byte(" "), bound+1-len(c.Body)), c.Body...), 0600)
	limit := writeAdmission(t, dir, "limit.json", append(bytes.Repeat([]byte(" "), bound-len(c.Body)), c.Body...), 0600)
	for name, args := range map[string][]string{
		"no_kind":      {"--input-file", good},
		"no_file":      {"--kind", c.Kind},
		"extra":        {"--kind", c.Kind, "--input-file", good, "extra"},
		"unknown_flag": {"--kind", c.Kind, "--input-file", good, "--origin", "https://example.test"},
		"unknown_kind": {"--kind", "transition-observation", "--input-file", good},
		"wrong_kind":   {"--kind", "resume-disposal", "--input-file", good},
		"relative":     {"--kind", c.Kind, "--input-file", "good.json"},
		"unclean":      {"--kind", c.Kind, "--input-file", dir + "/./good.json"},
		"symlink":      {"--kind", c.Kind, "--input-file", link},
		"hardlink":     {"--kind", c.Kind, "--input-file", hard},
		"group_write":  {"--kind", c.Kind, "--input-file", writable},
		"other_write":  {"--kind", c.Kind, "--input-file", other},
		"empty":        {"--kind", c.Kind, "--input-file", empty},
		"oversize":     {"--kind", c.Kind, "--input-file", large},
		"directory":    {"--kind", c.Kind, "--input-file", dir},
	} {
		var out bytes.Buffer
		if e := run(append([]string{"checkpoint", "command-hash"}, args...), &out); e == nil || out.Len() != 0 {
			t.Fatalf("%s accepted: %s", name, out.String())
		}
	}
	// Exactly the bound is accepted.
	var out bytes.Buffer
	if e := run([]string{"checkpoint", "command-hash", "--kind", c.Kind, "--input-file", limit}, &out); e != nil {
		t.Fatal("bound refused", e)
	}
}
