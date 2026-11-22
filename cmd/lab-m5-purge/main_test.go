package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/m5purge"
)

func nowhere(t *m5purge.Teardown) *m5purge.Env {
	return &m5purge.Env{Teardown: t, Root: "/nonexistent"}
}

func TestArguments(t *testing.T) {
	sha := strings.Repeat("a", 64)
	for _, args := range [][]string{
		nil,
		{"unknown"},
		{"allowlist"},
		{"allowlist", "--teardown", "m-b"},
		{"allowlist", "--teardown", "m-a", "--plan-sha256", sha},
		{"plan", "--teardown", "m-a"},
		{"plan", "--teardown", "m-a", "--manifest-sha256", sha},
		{"plan", "--manifest-sha256", sha, "--anchors", "a,b,c,d"},
		{"plan", "--teardown", "m-a", "--anchors", "a,b"},
		{"plan", "--teardown", "m-a", "--manifest-sha256", sha, "--anchors", "a", "--plan-sha256", sha},
		{"apply", "--teardown", "m-a"},
		{"apply", "--plan-sha256", sha},
		{"apply", "--teardown", "m-a", "--plan-sha256", sha, "--manifest-sha256", sha},
		{"apply", "--teardown", "m-a", "--plan-sha256", sha, "extra"},
		// W6 is pending: plan and apply refuse before touching anything.
		{"plan", "--teardown", "w6", "--manifest-sha256", sha, "--anchors", "a,b,c,d"},
		{"apply", "--teardown", "w6", "--plan-sha256", sha},
	} {
		if err := run(args, &bytes.Buffer{}, nowhere); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestAllowlistIsStatic(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"allowlist", "--teardown", "m-a"}, &out, nowhere); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"teardown: m-a", "installation: m5-20261120", "/etc/.agents-cloud-recovery-m5-20261120",
		"/var/lib/agents-cloud/.recovery-m5-20261120/lab-fs", "abandon w3c-f4", "private/node-ca/ca-key.pem", "service-agent/identity.json",
		"5f12c26f93f05c932301bbd7f96e4459fee637c4df14c338ac2ae592fef4e6ec", "daf16f1fc797364b90bb222ecab7c455bfc94f0cb133d3cf598b7152fa8ae066",
		"61136b71e6543f23e729b85c31a98bc3b4d9a5c21cd0b3b6c3dd1321cc44017a", "no overwrite", "never touched: every other recovery anchor",
		"/opt/agents-cloud-lab/m5-teardown-20261120/state", "state: /opt/agents-cloud-lab/m5-purge-m5-20261120/state"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("allowlist output omits %q:\n%s", want, out.String())
		}
	}
	out.Reset()
	if err := run([]string{"allowlist", "--teardown", "w6"}, &out, nowhere); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "pending values") || strings.Contains(out.String(), "remove:") {
		t.Fatalf("w6 allowlist:\n%s", out.String())
	}
}

func TestPrintedTicketHashIsWithheld(t *testing.T) {
	r := m5purge.Removal{Class: "enrollment-ticket", Record: m5purge.Record{SHA256: strings.Repeat("b", 64)}}
	if row(r).SHA256 != m5purge.Withheld {
		t.Fatal("ticket hash printed")
	}
	r.Class = "server-ca-key"
	if row(r).SHA256 != r.Record.SHA256 {
		t.Fatal("key hash not printed")
	}
}
