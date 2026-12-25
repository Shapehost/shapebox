package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"testing/iotest"
)

const unitExport = `StandardError=inherit
LogRateLimitIntervalUSec=30s
LogRateLimitBurst=100
LogNamespace=
StandardOutput=journal
LoadState=loaded
Id=shapebox-node.service
`

func TestUnitProperties(t *testing.T) {
	const want = `{"section":"Unit","reported_properties":{"Id":"shapebox-node.service","LoadState":"loaded","LogNamespace":"default","LogRateLimitBurst":100,"LogRateLimitIntervalUSec":"30s","StandardError":"inherit","StandardOutput":"journal"}}`
	var out, diag bytes.Buffer
	if run([]string{"Unit"}, strings.NewReader(unitExport), &out, &diag) != 0 || out.String() != want+"\n" || diag.Len() != 0 {
		t.Fatal("unexpected unit summary")
	}
}

func TestBackupServiceJournalRouting(t *testing.T) {
	const service = "shapebox-control-plane-backup.service"
	export := strings.NewReplacer("shapebox-node.service", service, "LogNamespace=", "LogNamespace=private-backups").Replace(unitExport)
	const want = `{"section":"Unit","reported_properties":{"Id":"shapebox-control-plane-backup.service","LoadState":"loaded","LogNamespace":"named","LogRateLimitBurst":100,"LogRateLimitIntervalUSec":"30s","StandardError":"inherit","StandardOutput":"journal"}}`
	var out, diag bytes.Buffer
	if run([]string{"Unit"}, strings.NewReader(export), &out, &diag) != 0 || out.String() != want+"\n" || diag.Len() != 0 {
		t.Fatal("unexpected backup service summary")
	}
	for _, invalid := range []string{
		"shapebox-control-plane-backup.timer",
		"shapebox-control-plane-backup@private.service",
		"shapebox-control-plane-backup-copy.service",
		"/private/" + service,
	} {
		out.Reset()
		diag.Reset()
		input := strings.Replace(export, service, invalid, 1)
		if run([]string{"Unit"}, strings.NewReader(input), &out, &diag) != 2 || out.Len() != 0 ||
			diag.String() != "invalid or unsupported configuration export\n" {
			t.Fatal("expected fixed refusal for unrelated backup unit")
		}
	}
}

func TestUnitRoutingRedaction(t *testing.T) {
	for _, tc := range []struct{ unit, mode, interval string }{
		{"control-plane", "file", "0"},
		{"helper", "append", "infinity"},
		{"network", "truncate", "250ms"},
		{"node", "named-fd", "50us"},
	} {
		export := strings.NewReplacer("node.service", tc.unit+".service", "Output=journal", "Output="+tc.mode,
			"Error=inherit", "Error=journal+console", "Namespace=", "Namespace=private-prefix",
			"=100", "=0", "=30s", "="+tc.interval).Replace(unitExport)
		var out, diag bytes.Buffer
		if run([]string{"Unit"}, strings.NewReader(export), &out, &diag) != 0 || diag.Len() != 0 ||
			strings.Contains(out.String(), "private") || !strings.Contains(out.String(), `"LogNamespace":"named"`) ||
			!strings.Contains(out.String(), `"StandardOutput":"`+tc.mode+`"`) || !strings.Contains(out.String(), `"LogRateLimitBurst":0`) {
			t.Fatal("incorrect routing or namespace disclosure")
		}
	}
}

func TestUnitRefusesIncompleteAndUnrelatedExports(t *testing.T) {
	cases := []string{"", unitExport + "\n", unitExport + "Environment=private\n", unitExport + unitExport,
		strings.TrimSuffix(unitExport, "\n"), strings.ReplaceAll(unitExport, "\n", "\r\n")}
	for _, line := range strings.Split(strings.TrimSuffix(unitExport, "\n"), "\n") {
		cases = append(cases, strings.Replace(unitExport, line+"\n", "", 1), unitExport+line+"\n")
	}
	for _, change := range [][2]string{
		{"StandardError=inherit", "StandardOutput=journal"}, {"LogNamespace=", "Other=private"},
		{"node.service", "unrelated.service"}, {"loaded", "not-found"}, {"journal", "file:/private/data"},
		{"inherit", "fd:private"}, {"journal", ""}, {"Namespace=", "Namespace=\x00private"},
		{"Namespace=", "Namespace=private\xff"}, {"Namespace=", "Namespace=" + strings.Repeat("x", maxLine)},
		{"Namespace=", "Namespace=" + strings.Repeat("x", maxBytes)}, {"Namespace=", "Namespace=private/path"},
		{"30s", "private"}, {"30s", "-1"}, {"100", "4294967296"}, {"100", "00"}, {"100", "unlimited"},
	} {
		cases = append(cases, strings.Replace(unitExport, change[0], change[1], 1))
	}
	for i, export := range cases {
		var out, diag bytes.Buffer
		if run([]string{"Unit"}, strings.NewReader(export), &out, &diag) != 2 || out.Len() != 0 ||
			diag.String() != "invalid or unsupported configuration export\n" {
			t.Fatalf("case %d did not return a fixed refusal", i)
		}
	}
}

func TestUnitIOErrors(t *testing.T) {
	var out, diag bytes.Buffer
	if run([]string{"Unit"}, iotest.ErrReader(errors.New("private")), &out, &diag) != 2 ||
		out.Len() != 0 || diag.String() != "invalid or unsupported configuration export\n" {
		t.Fatal("bad read handling")
	}
	diag.Reset()
	if run([]string{"Unit"}, strings.NewReader(unitExport), brokenWriter{}, &diag) != 2 || diag.String() != "summary write failed\n" {
		t.Fatal("bad write handling")
	}
}
