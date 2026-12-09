package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
