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
		{"allowlist", "--teardown", "m-e"},
		{"plan", "--teardown", "m-d", "--manifest-sha256", sha},
		{"apply", "--teardown", "m-d"},
		{"plan", "--teardown", "m-b", "--manifest-sha256", sha},
		{"apply", "--teardown", "m-b"},
		{"plan", "--teardown", "m-c", "--manifest-sha256", sha},
		{"apply", "--teardown", "m-c"},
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
		// W6 is bound: plan with another manifest and other anchors, and apply
		// on no host, refuse before touching anything.
		{"plan", "--teardown", "w6", "--manifest-sha256", sha, "--anchors", "a,b,c,d"},
		{"apply", "--teardown", "w6", "--plan-sha256", sha},
		{"plan", "--teardown", "w6"},
		{"apply", "--teardown", "w6"},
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
	if err := run([]string{"allowlist", "--teardown", "m-b"}, &out, nowhere); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"teardown: m-b (docs/reports/m5-lab02-mb3-2026-11-23.md)", "installation: m5-20261122", "/etc/.agents-cloud-recovery-m5-20261122",
		"/var/lib/agents-cloud/.recovery-m5-20261122/lab-fs", "abandon w5-i2", "1c0565c64fce208c82e91f62d5e694fc80f370e4accff72c40083bd604302509",
		"c510f2919b9093b99abb82f1719450fb0c24ce346cb86281d222f7bf91103ba8", "97a415ff685ac74c70973e1321173744d7e4f1b24287274db9c7a22dff9b58db",
		"(561 files, 41 dirs, 60389553 bytes)", "exact: lab archive verified in place, not copied: 10 images; special files not copied: 6; removals: exactly 9 files; kept secret-like names: exactly 0",
		"exact removal: node-identity: /var/lib/agents-cloud/.recovery-m5-20261122/lab-fs/service-agent/identity.json",
		"exact removal: server-ca-key: /var/lib/.agents-cloud-recovery-m5-20261122/server-ca/ca-key.pem",
		"/opt/agents-cloud-lab/m5-teardown-20261122/state", "state: /opt/agents-cloud-lab/m5-purge-m5-20261122/state"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("m-b allowlist output omits %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "m5-20261120") || strings.Count(out.String(), "exact removal: ") != 9 {
		t.Fatalf("m-b allowlist:\n%s", out.String())
	}
	out.Reset()
	if err := run([]string{"allowlist", "--teardown", "m-c"}, &out, nowhere); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"teardown: m-c (docs/reports/m5-lab02-mc-2026-11-28.md)", "installation: m5-20261127", "/etc/.agents-cloud-recovery-m5-20261127",
		"abandon w3pp-e4-cold, accept-loss route", "6eb82ab6d99d91d82632176b05bdfc157e59f17ede0fbaf621ca5a3c0ca3e169",
		"54dece84e0d54df5622f309f59bb135faf4ed589ca22fb8469aa752157a4b821",
		"accept-loss: lab image /var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs removed unattached, its contents NOT ARCHIVED (loss decision sha256 689a63ccef878fecfcadfd6a852661efd22619483d953be7e062eb5d54808bf8)",
		"boot c1613882-bc6d-4db9-8b52-352ee9565fe3, helper close never-started-after-reboot, run_sshd_recreated [plan]",
		"no lab-fs in /var/lib/agents-cloud/.recovery-m5-20261127 (only owner.json)",
		"exact: lab archive verified in place, not copied: 0 images; special files not copied: 0; removals: exactly 8 files; kept secret-like names: exactly 0",
		"exact removal: server-ca-key: /var/lib/.agents-cloud-recovery-m5-20261127/server-ca/ca-key.pem",
		"exact removal: enrollment-ticket: /etc/.agents-cloud-recovery-m5-20261127/services-configuration/ticket",
		"/opt/agents-cloud-lab/m5-teardown-20261127/state", "state: /opt/agents-cloud-lab/m5-purge-m5-20261127/state"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("m-c allowlist output omits %q:\n%s", want, out.String())
		}
	}
	// No lab class is offered for removal: nothing of the lab filesystem was archived.
	if strings.Contains(out.String(), "m5-20261122") || strings.Contains(out.String(), "identity.json") || strings.Contains(out.String(), "lab-fs/") ||
		strings.Count(out.String(), "exact removal: ") != 8 || strings.Count(out.String(), "remove: ") != 9 {
		t.Fatalf("m-c allowlist:\n%s", out.String())
	}
	out.Reset()
	if err := run([]string{"allowlist", "--teardown", "m-d"}, &out, nowhere); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"teardown: m-d (docs/reports/m5-lab02-md-2026-12-01.md)", "installation: m5-20261130", "/etc/.agents-cloud-recovery-m5-20261130",
		"/var/lib/agents-cloud/.recovery-m5-20261130/lab-fs", "abandon w5ppp-i5", "b82495821af3a8c45ede5445c7121a2cd87119f1dbe8b1580ab386bd0bf7c8cc",
		"3170736df207a148869e1cd6dd817c55beda264b8bb0e6976b3114846c13954f", "a79f3f95076f8f24774510c2f60feadc56dfff0be370e70acb8cd737bff68ca5",
		"(144 files, 47 dirs, 109688122 bytes)", "exact: lab archive verified in place, not copied: 13 images; special files not copied: 6; removals: exactly 9 files; kept secret-like names: exactly 0",
		"exact removal: node-identity: /var/lib/agents-cloud/.recovery-m5-20261130/lab-fs/service-agent/identity.json",
		"required: /var/lib/agents-cloud/.recovery-m5-20261130/lab-fs/abandoned-w5ppp-i5/fleet/4e17ad4dd623897b8245f42335ccc7c9/persistent-ownership/8f6031a36244d5309715b25455eb6fdf.prepared.json: ",
		"required: /var/lib/agents-cloud/.recovery-m5-20261130/lab-fs/workspace/persistent-network/8f6031a36244d5309715b25455eb6fdf.released.json: ",
		"/opt/agents-cloud-lab/m5-teardown-20261130/state", "state: /opt/agents-cloud-lab/m5-purge-m5-20261130/state"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("m-d allowlist output omits %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "m5-20261127") || strings.Count(out.String(), "exact removal: ") != 9 || strings.Count(out.String(), "required: ") != 2 {
		t.Fatalf("m-d allowlist:\n%s", out.String())
	}
	out.Reset()
	if err := run([]string{"allowlist", "--teardown", "w6"}, &out, nowhere); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"teardown: w6 (docs/reports/m5-lab02-w6-2026-12-04.md)", "installation: m5-20261204", "/etc/.agents-cloud-recovery-m5-20261204",
		"/var/lib/agents-cloud/.recovery-m5-20261204/lab-fs", "input: r4 teardown (success path)", "c21545895c9e4cee1ba0fa082d8db2b7e75dc0dac5133657c528b916e24cff68",
		"56f175338e2ac14410a40ba7cbf09cc5599fb817c259c27f132cc4b5aed91165", "4248cb6a4c2c78cdf26c73bbf7b5160bb79a5fcb4e34ea3ccf902f100f1762fe",
		"(419 files, 35 dirs, 6768068 bytes)", "exact: lab archive verified in place, not copied: 2 images; special files not copied: 0; removals: exactly 9 files; kept secret-like names: exactly 0",
		"exact removal: node-identity: /var/lib/agents-cloud/.recovery-m5-20261204/lab-fs/service-agent/identity.json",
		"exact removal: server-ca-key: /var/lib/.agents-cloud-recovery-m5-20261204/server-ca/ca-key.pem",
		"/opt/agents-cloud-lab/m5-teardown-20261204/state", "state: /opt/agents-cloud-lab/m5-purge-m5-20261204/state"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("w6 allowlist output omits %q:\n%s", want, out.String())
		}
	}
	// The success path: no abandon shape, no required line; the kept console
	// tail is never a removal.
	if strings.Contains(out.String(), "pending values") || strings.Contains(out.String(), "abandon w") || strings.Contains(out.String(), "m5-20261130") ||
		strings.Contains(out.String(), "helper-console") || strings.Count(out.String(), "exact removal: ") != 9 || strings.Count(out.String(), "required: ") != 0 {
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

// TestPlanSummaryListsTheRequiredLines: the plan JSON carries the m-d
// required lab files as plan observed them, and no such key otherwise.
func TestPlanSummaryListsTheRequiredLines(t *testing.T) {
	req := []m5purge.RequiredLabFile{{Path: "/var/lib/agents-cloud/.recovery-m5-20261130/lab-fs/workspace/x.released.json",
		Record: m5purge.Record{Kind: "file", Inode: 7, Mode: 0o600, Size: 2, SHA256: strings.Repeat("c", 64)}}}
	p := &m5purge.Plan{Installation: "m5-20261130", RequiredLabFiles: req}
	out := planSummary(m5purge.MD, strings.Repeat("a", 64), p, nil)
	if got, ok := out["required_lab_files"].([]m5purge.RequiredLabFile); !ok || len(got) != 1 || got[0] != req[0] {
		t.Fatalf("required_lab_files %v", out["required_lab_files"])
	}
	if out["plan"] != "/opt/agents-cloud-lab/m5-purge-m5-20261130/state/plan.json" || out["plan_sha256"] != strings.Repeat("a", 64) {
		t.Fatalf("summary %v", out)
	}
	p.RequiredLabFiles = nil
	if _, ok := planSummary(m5purge.MB, strings.Repeat("a", 64), p, nil)["required_lab_files"]; ok {
		t.Fatal("required_lab_files printed for a binding without them")
	}
}
