package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestHelperObservationIsBoundedReportedOnly(t *testing.T) {
	for _, status := range []string{"PreflightPassed", "Blocked", "NeedsReboot", "Ready"} {
		t.Run(status, func(t *testing.T) {
			r := observeHelper(context.Background(), "/run/helper.sock", func(ctx context.Context, path string) (string, error) {
				if _, ok := ctx.Deadline(); !ok {
					t.Error("missing deadline")
				}
				return status, nil
			})
			if r.Ready || !r.ReportedOnly {
				t.Fatal("readiness claimed")
			}
			if status == "Ready" {
				if r.Status != "unavailable" {
					t.Fatal(r)
				}
			} else if r.Status != "available" || r.PreflightStatus != status {
				t.Fatal(r)
			}
		})
	}
	r := observeHelper(context.Background(), "/run/helper.sock", func(context.Context, string) (string, error) { return "", errors.New("private /root/profile") })
	b, e := json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	if r.Status != "unavailable" || strings.Contains(string(b), "private") {
		t.Fatal(string(b))
	}
	if r := observeHelper(context.Background(), "/run/helper.sock", nil); r.Status != "unavailable" {
		t.Fatal(r)
	}
}
func TestCredentialAllowlist(t *testing.T) {
	for _, name := range []string{"node.json", "ticket", "server-ca.pem", "node-ca.pem", "publication-backend.json", "publication-credentials.json"} {
		if !credentialPath(credentialDirectory + "/" + name) {
			t.Fatal(name)
		}
	}
	for _, p := range []string{credentialDirectory + "/identity.json", credentialDirectory + "/../ticket", "/run/credentials/other.service/ticket", "/tmp/ticket"} {
		if credentialPath(p) {
			t.Fatal("unsafe allowed", p)
		}
		if _, e := readCredential(p); e == nil {
			t.Fatal("unsafe read", p)
		}
	}
}
