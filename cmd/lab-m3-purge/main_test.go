package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/m3purge"
)

func TestArguments(t *testing.T) {
	sha := strings.Repeat("a", 64)
	for _, args := range [][]string{
		nil,
		{"unknown"},
		{"allowlist", "--plan-sha256", sha},
		{"plan"},
		{"plan", "--manifest-sha256", sha},
		{"plan", "--anchors", "a,b"},
		{"plan", "--manifest-sha256", sha, "--anchors", "a", "--plan-sha256", sha},
		{"apply"},
		{"apply", "--plan-sha256", sha, "--manifest-sha256", sha},
		{"apply", "--plan-sha256", sha, "extra"},
	} {
		if err := run(args, &bytes.Buffer{}, &m3purge.Env{Root: "/nonexistent"}); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestAllowlistIsStatic(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"allowlist"}, &out, &m3purge.Env{}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"installation: m3-20261119", "/etc/.agents-cloud-recovery-m3-20261119", "never touched: the m3-20261118 anchors",
		"private/node-ca/ca-key.pem", "no overwrite", m3purge.StateDir, "/opt/agents-cloud-lab/m3-teardown-20261119/state"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("allowlist output omits %q:\n%s", want, out.String())
		}
	}
}

func TestPrintedTicketHashIsWithheld(t *testing.T) {
	r := m3purge.Removal{Class: "enrollment-ticket", Record: m3purge.Record{SHA256: strings.Repeat("b", 64)}}
	if row(r).SHA256 != m3purge.Withheld {
		t.Fatal("ticket hash printed")
	}
	r.Class = "server-ca-key"
	if row(r).SHA256 != r.Record.SHA256 {
		t.Fatal("key hash not printed")
	}
}
