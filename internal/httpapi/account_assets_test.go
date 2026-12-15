package httpapi

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAccountAssetBundle(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		b, err := accountAssets.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	want := bytes.Join([][]byte{read("account_ui.js"), read("membership_ui.js")}, []byte("\n"))
	w := httptest.NewRecorder()
	if !serveAccountAsset(w, httptest.NewRequest(http.MethodGet, "/account-ui.js", nil)) ||
		w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/javascript; charset=utf-8" ||
		!bytes.Equal(w.Body.Bytes(), want) {
		t.Fatalf("unexpected account bundle, status %d, type %q, got %d bytes, want %d", w.Code, w.Header().Get("Content-Type"), w.Body.Len(), len(want))
	}
	if serveAccountAsset(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/membership-ui.js", nil)) {
		t.Fatal("unexpected standalone membership module")
	}
}
