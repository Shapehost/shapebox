package userclient

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/desktoprelay"
	"github.com/coder/websocket"
)

func TestAndroidActionAndDesktopRoutesCarrySessionAndTypedBody(t *testing.T) {
	var seen []string
	var origin string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" {
			loginResponse(w)
			return
		}
		if cookie, e := r.Cookie("agents-cloud-dev"); e != nil || cookie.Value != "secret-cookie" {
			t.Error("missing session cookie")
		}
		if r.Method != "GET" && (r.Header.Get("X-CSRF-Token") != "secret-csrf" || r.Header.Get("Origin") != origin) {
			t.Error("missing CSRF or origin on mutation")
		}
		body, _ := io.ReadAll(r.Body)
		seen = append(seen, r.Method+" "+r.URL.Path+" "+string(body))
		switch {
		case strings.HasSuffix(r.URL.Path, "/attach"):
			c, e := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{desktoprelay.BrowserProtocol}})
			if e != nil {
				return
			}
			defer c.CloseNow()
			_, hello, _ := c.Read(r.Context())
			if string(hello) != `{"ticket":"one-use"}` {
				t.Errorf("hello %s", hello)
			}
			c.Write(r.Context(), websocket.MessageBinary, []byte("RFB 003.008\n"))
			c.Read(r.Context())
		case strings.HasSuffix(r.URL.Path, "/tickets"):
			w.Write([]byte(`{"ticket":"one-use","expires_at":"2999-01-01T00:00:00Z"}`))
		case strings.HasSuffix(r.URL.Path, "/exec"):
			w.WriteHeader(403)
			w.Write([]byte(`{"error":"raw_android_access_not_offered"}`))
		case strings.HasSuffix(r.URL.Path, "/files"):
			w.WriteHeader(202)
			w.Write([]byte(`{}`))
		default:
			w.WriteHeader(202)
			w.Write([]byte(`{"operation":{"id":"op"}}`))
		}
	}))
	defer server.Close()
	origin = server.URL
	c := openTest(t, origin, privateDir(t))
	ctx := context.Background()
	if e := c.Login(ctx, "a@example.test", "password"); e != nil {
		t.Fatal(e)
	}
	if _, e := c.AndroidAction(ctx, "p", "m", AndroidActionInput{Key: "0123456789abcdef", Action: "describe"}); e != nil {
		t.Fatal(e)
	}
	if _, e := c.AndroidAction(ctx, "p", "m", AndroidActionInput{Key: "short", Action: "describe"}); e == nil {
		t.Fatal("short key accepted")
	}
	if _, e := c.AndroidOperation(ctx, "p", "m", "op"); e != nil {
		t.Fatal(e)
	}
	if _, e := c.CreateDesktop(ctx, "p", "m", "0123456789abcdef", "control", "portrait"); e != nil {
		t.Fatal(e)
	}
	if _, e := c.CreateDesktop(ctx, "p", "m", "0123456789abcdef", "raw", ""); e == nil {
		t.Fatal("unknown desktop mode accepted")
	}
	conn, e := c.AttachDesktop(ctx, "p", "m", "d1")
	if e != nil {
		t.Fatal(e)
	}
	b := make([]byte, 12)
	if _, e = io.ReadFull(conn, b); e != nil || string(b) != "RFB 003.008\n" {
		t.Fatal(e, string(b))
	}
	conn.Close()
	rejected, e := c.ProbeAdmission(ctx, "/v1/projects/p/machines/m/exec", []byte(`{"key":"k"}`))
	if e != nil || rejected.Status != 403 || rejected.Code != "raw_android_access_not_offered" {
		t.Fatal(rejected, e)
	}
	if _, e = c.ProbeAdmission(ctx, "/v1/projects/p/machines/m/files", []byte(`{}`)); e == nil {
		t.Fatal("accepted probe reported as refusal")
	}
	if _, e = c.ProbeAdmission(ctx, "/v1/admin/users", []byte(`{}`)); e == nil {
		t.Fatal("non-project probe path accepted")
	}
	var first struct {
		Key    string `json:"key"`
		Action string `json:"action"`
	}
	if !strings.HasPrefix(seen[0], "POST /v1/projects/p/machines/m/android/actions ") || json.Unmarshal([]byte(strings.SplitN(seen[0], " ", 3)[2]), &first) != nil || first.Action != "describe" || first.Key != "0123456789abcdef" {
		t.Fatalf("android body %v", seen)
	}
	if !strings.Contains(strings.Join(seen, "\n"), `POST /v1/projects/p/machines/m/desktops {"key":"0123456789abcdef","mode":"control","orientation":"portrait"}`) {
		t.Fatalf("desktop body %v", seen)
	}
}
