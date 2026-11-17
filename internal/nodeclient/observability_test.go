package nodeclient

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCommandInboxRecordsCountsNamesOnly(t *testing.T) {
	state := t.TempDir()
	if c, r, err := CommandInboxRecords(state); err != nil || c != 0 || r != 0 {
		t.Fatal("missing inbox must be empty", c, r, err)
	}
	dir := filepath.Join(state, "command-inbox")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{strings.Repeat("a", 32) + ".command.json", strings.Repeat("b", 32) + ".command.json", strings.Repeat("a", 32) + ".receipt.json"} {
		// Unparseable content proves records are never opened.
		if err := os.WriteFile(filepath.Join(dir, name), []byte("not json"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if c, r, err := CommandInboxRecords(state); err != nil || c != 2 || r != 1 {
		t.Fatal(c, r, err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CommandInboxRecords(state); err == nil {
		t.Fatal("unsafe inbox permissions accepted")
	}
}

func TestMetricsListenLoopbackOnly(t *testing.T) {
	base := Config{ServerURL: "https://cp.example", ServerCAFile: "/a", NodeCAFile: "/b", TicketFile: "/c", StateDirectory: "/d"}
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	ok := base
	ok.MetricsListen = "127.0.0.1:9465"
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"0.0.0.0:9465", "10.1.2.3:9465", "localhost:9465", "127.0.0.1"} {
		c := base
		c.MetricsListen = bad
		if c.Validate() == nil {
			t.Fatal("accepted", bad)
		}
	}
}
