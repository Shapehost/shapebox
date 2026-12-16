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

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/userclient"
)

func TestRetirementInputFileSafety(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "constraints.json")
	raw := []byte(`{"historical_helper_sha256":"nonsecret"}`)
	if e := os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	got, e := readResumeRetirementInput(path)
	if e != nil || !bytes.Equal(got, raw) {
		t.Fatal(e)
	}
	link := filepath.Join(dir, "link")
	if e = os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if _, e = readResumeRetirementInput(link); e == nil {
		t.Fatal("symlink accepted")
	}
	if e = os.Link(path, filepath.Join(dir, "hardlink")); e != nil {
		t.Fatal(e)
	}
	if _, e = readResumeRetirementInput(path); e == nil {
		t.Fatal("hardlink accepted")
	}
	os.Remove(filepath.Join(dir, "hardlink"))
	if e = os.Chmod(path, 0666); e != nil {
		t.Fatal(e)
	}
	if _, e = readResumeRetirementInput(path); e == nil {
		t.Fatal("writable input accepted")
	}
	os.Chmod(path, 0600)
	if e = os.WriteFile(path, []byte(strings.Repeat("x", 65537)), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = readResumeRetirementInput(path); e == nil {
		t.Fatal("oversized input accepted")
	}
	if _, e = readResumeRetirementInput(dir); e == nil {
		t.Fatal("directory accepted")
	}
	if _, e = readResumeRetirementInput("relative.json"); e == nil {
		t.Fatal("relative path accepted")
	}
}
func TestRetirementCLIMissingOrGenericFlags(t *testing.T) {
	for _, args := range [][]string{{"checkpoint-resume-retire"}, {"checkpoint-resume-retire", "--body", "{}"}, {"checkpoint-resume-retire", "--input-file", "/missing", "--request", "r", "--project", "p", "--machine", "m", "extra"}} {
		var out bytes.Buffer
		if e := userCommandInput(args, strings.NewReader("must-not-be-read"), &out); e == nil || out.Len() != 0 {
			t.Fatal("invalid CLI accepted")
		}
	}
}

func TestRetirementCLIExactInputLimit(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	spec := userclient.ResumeRetirementInput{
		ExpectedOwnership: checkpoint.Ownership{
			Version: 1, CheckpointID: strings.Repeat("a", 32), ManifestSHA256: strings.Repeat("b", 64),
			Phase: "resume_claimed", Revision: 2, SourceExit: &checkpoint.ExitProof{}, Resume: &checkpoint.ResumeIdentity{},
		},
		HistoricalHelperSHA256: strings.Repeat("c", 64), HistoricalProvenanceSHA256: strings.Repeat("d", 64),
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	// The closing brace must survive at byte 65536. Non-secret constraints
	// may be readable by others, even when the process has a private umask.
	path := filepath.Join(dir, "constraints.json")
	if err := os.WriteFile(path, append(bytes.Repeat([]byte(" "), 65536-len(raw)), raw...), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}

	machine := strings.Repeat("e", 32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "shapebox-dev", Value: "session", Path: "/", HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "admin"}, "csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		var got userclient.ResumeRetirementInput
		if r.Method != "POST" || r.URL.Path != "/v1/projects/project/machines/"+machine+"/checkpoint-resume-retire" ||
			json.NewDecoder(r.Body).Decode(&got) != nil || got.HistoricalProvenanceSHA256 != spec.HistoricalProvenanceSHA256 {
			t.Error("unexpected retirement request")
		}
		w.Write([]byte(`{"accepted":true}`))
	}))
	defer server.Close()
	common := []string{"--origin", server.URL, "--dev-loopback", "--state-dir", filepath.Join(dir, "state")}
	login := append([]string{"login", "--email", "admin@example.test", "--password-stdin"}, common...)
	var out bytes.Buffer
	if err := userCommandInput(login, strings.NewReader("password\n"), &out); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	args := append([]string{"checkpoint-resume-retire", "--request", "retire-one", "--project", "project",
		"--machine", machine, "--input-file", path}, common...)
	if err := userCommandInput(args, strings.NewReader(""), &out); err != nil || strings.TrimSpace(out.String()) != `{"accepted":true}` {
		t.Fatal(err, out.String())
	}
}
