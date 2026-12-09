package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/transitiontest/admissiontest"
	"github.com/shapehost/shapebox/internal/userclient"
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

// The runbook saves `shapebox user ...` output and feeds that file to
// command-hash. Those admission and status commands must print the CP bytes
// verbatim (the generic printer re-encodes through `any`, which reorders keys
// and rounds integers above 2^53), and the saved output must hash to the
// golden selection.
func TestCheckpointCommandHashFromSavedUserOutput(t *testing.T) {
	project, target, id := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	byKind := map[string]admissiontest.Case{}
	for _, c := range admissiontest.Cases() {
		byKind[c.Kind] = c
	}
	var serve []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "agents-cloud-dev", Value: "session", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "operator"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		w.Write(serve)
	}))
	defer server.Close()
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	os.Chmod(dir, 0700)
	common := []string{"--origin", server.URL, "--dev-loopback", "--state-dir", filepath.Join(dir, "state")}
	var out bytes.Buffer
	if e := userCommandInput(append(append([]string{"login"}, common...), "--email", "operator@example.test", "--password-stdin"), strings.NewReader("password\n"), &out); e != nil {
		t.Fatal(e)
	}
	for _, item := range []struct{ kind, action, flag, input string }{
		{"transition-resume", "checkpoint-transition-resume", "--machine", `{"preparation_id":"` + id + `"}`},
		{"transition-collect", "checkpoint-transition-collect", "--checkpoint", `{}`},
		{"transition-cleanup", "checkpoint-transition-cleanup", "--machine", `{}`},
		{"transition-terminal", "checkpoint-transition-terminal", "--machine", `{"kind":"never_launched"}`},
		{"transition-disposal", "checkpoint-transition-disposal", "--machine", `{"terminal_operation_id":"` + id + `"}`},
		{"transition-ambiguous-disposal", "checkpoint-transition-ambiguous-disposal", "--machine", `{"terminal_operation_id":"` + id + `"}`},
		{"transition-predecessor-disposal", "checkpoint-transition-predecessor-disposal", "--machine", `{"terminal_operation_id":"` + id + `"}`},
		{"resume-disposal", "checkpoint-resume-disposal", "", ""},
	} {
		c := byKind[item.kind]
		serve = c.Body
		want := userclient.CommandHash{Version: 1, Kind: c.Kind, NodeCommand: c.NodeCommand, Phase: c.Phase, OperationID: c.OperationID, CheckpointID: c.CheckpointID, NodeID: c.NodeID, CommandSHA256: c.CommandSHA256}
		args := append([]string{item.action}, common...)
		if item.action == "checkpoint-resume-disposal" {
			args = append(args, "--project", project, "--machine", target, "--operation", c.OperationID)
		} else {
			input := writeAdmission(t, dir, c.Kind+"-input.json", []byte(item.input), 0600)
			args = append(args, "--project", project, item.flag, target, "--request", c.Kind, "--input-file", input)
		}
		out.Reset()
		if e := userCommandInput(args, strings.NewReader("unused"), &out); e != nil {
			t.Fatal(c.Kind, e)
		}
		if !bytes.Equal(out.Bytes(), serve) {
			t.Fatalf("%s: shapebox user re-encoded the CP response", c.Kind)
		}
		saved := writeAdmission(t, dir, c.Kind+"-saved.json", out.Bytes(), 0600)
		out.Reset()
		if e := run([]string{"checkpoint", "command-hash", "--kind", c.Kind, "--input-file", saved}, &out); e != nil {
			t.Fatal(c.Kind, e)
		}
		var got userclient.CommandHash
		if e := json.Unmarshal(out.Bytes(), &got); e != nil || got != want {
			t.Fatalf("%s: %s want %+v", c.Kind, out.String(), want)
		}
	}
}
