//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStrictRequestJSON(t *testing.T) {
	type value struct {
		NodeID string
		Nested *struct{ ID int }
	}
	for _, raw := range []string{`{"NodeID":"a","NodeID":"b"}`, `{"NodeID":"a","nodeid":"b"}`, `{"Nested":{"ID":1,"id":2}}`, `{"unknown":1}`, `{} {}`, strings.Repeat("[", 66) + strings.Repeat("]", 66)} {
		var v value
		if strictJSON([]byte(raw), &v) == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	var v value
	if e := strictJSON([]byte(`{"NodeID":"a","Nested":{"ID":2}}`), &v); e != nil || v.NodeID != "a" {
		t.Fatal(e)
	}
}
func TestDiagnosticOutputBounded(t *testing.T) {
	var b bytes.Buffer
	if run([]string{"--unknown=secret"}, &b) != 1 {
		t.Fatal("code")
	}
	var r report
	if json.Unmarshal(b.Bytes(), &r) != nil || r.Reason != "invalid_arguments" || strings.Contains(b.String(), "secret") || b.Len() > 1024 {
		t.Fatal(b.String())
	}
}
func TestProtectedRequestReader(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires Linux root protected /root")
	}
	dir, e := os.MkdirTemp("/root", "inventory-diagnostic-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "request.json")
	if e = os.WriteFile(p, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if b, e := readRequest(p); e != nil || string(b) != "{}" {
		t.Fatalf("read: %v", e)
	}
	if e = os.Chmod(p, 0660); e != nil {
		t.Fatal(e)
	}
	if _, e = readRequest(p); e == nil {
		t.Fatal("writable request")
	}
	os.Chmod(p, 0600)
	link := filepath.Join(dir, "link")
	os.Symlink(p, link)
	if _, e = readRequest(link); e == nil {
		t.Fatal("symlink")
	}
	os.Remove(link)
	os.Link(p, link)
	if _, e = readRequest(p); e == nil {
		t.Fatal("hardlink")
	}
	os.Remove(link)
	os.Chmod(dir, 0770)
	if _, e = readRequest(p); e == nil {
		t.Fatal("writable ancestor")
	}
}
