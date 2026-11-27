//go:build linux

package localhelper

import (
	"io"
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

// The process metrics route is dispatched by the real helper server, behind
// the same peer UID check as every other route (OPS-10).
func TestProcessMetricsPeerCredentials(t *testing.T) {
	allowed, _, _ := startTestServer(t, uint32(os.Getuid()))
	resp, err := unixHTTP(allowed).Get("http://helper" + ProcessMetricsPath)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var got ProcessMetrics
	if resp.StatusCode != 200 || decodeHelperResponse(body, &got) != nil || !got.Valid() {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	denied, _, _ := startTestServer(t, uint32(os.Getuid()+1))
	resp, err = unixHTTP(denied).Get("http://helper" + ProcessMetricsPath)
	if err == nil {
		resp.Body.Close()
		t.Fatal("wrong UID read process metrics")
	}
}
