//go:build linux

package localhelper

import (
	"os"
	"testing"
)

func TestGenerationMetricsPeerCredentials(t *testing.T) {
	allowed, _, _ := startTestServer(t, uint32(os.Getuid()))
	resp, err := unixHTTP(allowed).Get("http://helper" + generationMetricsPath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	denied, _, _ := startTestServer(t, uint32(os.Getuid()+1))
	resp, err = unixHTTP(denied).Get("http://helper" + generationMetricsPath)
	if err == nil {
		resp.Body.Close()
		t.Fatal("wrong UID read generation metrics")
	}
}
