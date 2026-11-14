package machines

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestPreviewHostAndTokenIsolation(t *testing.T) {
	for _, host := range []string{"route.preview.test", "abc-123.vm.example.net"} {
		if !validPreviewHost(host) {
			t.Fatal(host)
		}
	}
	for _, host := range []string{"https://route.test", "127.0.0.1", "route.test:443", "Route.test", "route.test.", "-bad.test", "a..test", "localhost", "a/b.test"} {
		if validPreviewHost(host) {
			t.Fatal(host)
		}
	}
	token, a, e := previewToken("bootstrap")
	if e != nil {
		t.Fatal(e)
	}
	b, e := previewTokenHash(token, "session")
	if e != nil || bytes.Equal(a, b) {
		t.Fatal("token purposes alias")
	}
	raw, _ := json.Marshal(PreviewSession{Token: token})
	if strings.Contains(string(raw), token) {
		t.Fatal("token serialized")
	}
	raw, _ = json.Marshal(PreviewTicket{Token: token})
	if strings.Contains(string(raw), token) {
		t.Fatal("bootstrap serialized")
	}
}
