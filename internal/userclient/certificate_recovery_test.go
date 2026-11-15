package userclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCertificateRecoveryTicketIsPrivateAndNeverReturned(t *testing.T) {
	calls := 0
	node := strings.Repeat("1", 32)
	token := "private-ticket-must-not-print"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		calls++
		if r.URL.Path != "/v1/nodes/"+node+"/certificate-recovery" || r.Header.Get("X-CSRF-Token") != "secret-csrf" {
			t.Error("authority")
		}
		var q map[string]any
		json.NewDecoder(r.Body).Decode(&q)
		if q["prior_fingerprint"] != strings.Repeat("2", 64) || q["csr_sha256"] != strings.Repeat("3", 64) {
			t.Error("binding")
		}
		json.NewEncoder(w).Encode(map[string]any{"id": strings.Repeat("4", 32), "node_id": node, "expires_at": time.Now().Add(time.Minute), "token": token, "token_available": true})
	}))
	defer server.Close()
	c := openTest(t, server.URL, privateDir(t))
	defer c.Close()
	if e := c.Login(context.Background(), "a@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	output := filepath.Join(privateDir(t), "ticket.json")
	result, e := c.IssueCertificateRecovery(context.Background(), "request", node, strings.Repeat("2", 64), strings.Repeat("3", 64), 60, output)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(result)
	if strings.Contains(string(raw), token) {
		t.Fatal("token exposed")
	}
	st, e := os.Lstat(output)
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatal("ticket permissions", e)
	}
	b, _ := os.ReadFile(output)
	if !strings.Contains(string(b), token) {
		t.Fatal("ticket not written")
	}
	if _, e = c.IssueCertificateRecovery(context.Background(), "request", node, strings.Repeat("2", 64), strings.Repeat("3", 64), 60, output); e == nil || calls != 1 {
		t.Fatal("existing output overwritten or reissued")
	}
	alias := filepath.Join(filepath.Dir(output), "alias.json")
	if e = os.Symlink(output, alias); e != nil {
		t.Fatal(e)
	}
	if _, e = c.IssueCertificateRecovery(context.Background(), "other", node, strings.Repeat("2", 64), strings.Repeat("3", 64), 60, alias); e == nil || calls != 1 {
		t.Fatal("symlink output accepted")
	}
}
