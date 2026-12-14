package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"testing/iotest"
)

func TestOrderedDropIns(t *testing.T) {
	// Synthetic spelling and quantities only. These aren't policy defaults.
	export := `# /etc/systemd/journald.conf
[Journal]
# Storage=auto
Storage = volatile
SystemMaxUse=1G
RuntimeMaxUse=32M
SystemKeepFree=256M
SystemMaxFileSize=128M
MaxFileSec=1day
MaxRetentionSec=0
SystemMaxFiles=20
RateLimitIntervalSec=30s
RateLimitBurst=0
ForwardToSyslog=off
; ForwardToSyslog=on
SomethingElse=private
# /etc/systemd/journald.conf.d/private.conf
[Journal]
Storage=persistent
SystemMaxUse=2G
ForwardToSyslog=yes
ForwardToSocket=/private/socket
`
	want := `{"section":"Journal","explicit_settings":{"ForwardToSocket":"present","ForwardToSyslog":true,"MaxFileSec":"1day","MaxRetentionSec":"0","RateLimitBurst":0,"RateLimitIntervalSec":"30s","RuntimeMaxUse":"32M","Storage":"persistent","SystemKeepFree":"256M","SystemMaxFileSize":"128M","SystemMaxFiles":20,"SystemMaxUse":"2G"},"reassignments":3,"other_assignments":1}`
	var out, diag bytes.Buffer
	if run([]string{"Journal"}, strings.NewReader(export), &out, &diag) != 0 || out.String() != want+"\n" || diag.Len() != 0 {
		t.Fatal("unexpected summary")
	}
}

func TestUploadAndUnspecifiedSettings(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"[Upload]\nURL=https://private.invalid:19532\nServerKeyFile=/private/key\n",
			`{"section":"Upload","explicit_settings":{"URL":"present"},"reassignments":0,"other_assignments":1}`},
		{"[Upload]\n# URL=https://private.invalid\n",
			`{"section":"Upload","explicit_settings":{},"reassignments":0,"other_assignments":0}`},
	} {
		var out, diag bytes.Buffer
		if run([]string{"Upload"}, strings.NewReader(tc.input), &out, &diag) != 0 || out.String() != tc.want+"\n" || diag.Len() != 0 {
			t.Fatal("unexpected upload summary")
		}
	}
}

func TestRefuseUnsupportedExport(t *testing.T) {
	for i, raw := range []string{"", "# comments\n", "Storage=persistent\n", "[Upload]\nURL=private\n", "[Journal]\n[Other]\n",
		"[Journal]\nStorage=private\n", "[Journal]\nStorage=none\nStorage=\n", "[Journal]\nStorage=volatile",
		"[Journal]\nForwardToSocket=\n", "[Journal]\nStorage=pers\\\nistent\n",
		"[Journal]\nInvalid\n", "[Journal]\nMaxRetentionSec=-1\n", "[Journal]\nRateLimitBurst=4294967296\n",
		"[Journal]\nSystemMaxUse=10%\n", "[Journal]\nForwardToSyslog=maybe\n",
		"[Journal]\n# \xff\n", "[Journal]\n# a\x00b\n", "[Journal]\n#" + strings.Repeat("a", maxLine) + "\n",
		"[Journal]\n" + strings.Repeat("#x\n", maxBytes/3)} {
		var out, diag bytes.Buffer
		if run([]string{"Journal"}, strings.NewReader(raw), &out, &diag) != 2 || out.Len() != 0 || diag.String() != "invalid or unsupported configuration export\n" {
			t.Fatalf("case %d did not return a fixed refusal", i)
		}
	}
}

func TestInputOutputAndUsageErrors(t *testing.T) {
	var out, diag bytes.Buffer
	err := errors.New("private")
	if run([]string{"private"}, strings.NewReader(""), &out, &diag) != 2 || strings.Contains(diag.String(), "private") || out.Len() != 0 {
		t.Fatal("bad argument handling")
	}
	diag.Reset()
	if run([]string{"Journal"}, iotest.ErrReader(err), &out, &diag) != 2 || strings.Contains(diag.String(), "private") || out.Len() != 0 {
		t.Fatal("bad read handling")
	}
	diag.Reset()
	if run([]string{"Journal"}, strings.NewReader("[Journal]\n"), brokenWriter{}, &diag) != 2 || diag.String() != "summary write failed\n" {
		t.Fatal("bad write handling")
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("private") }
