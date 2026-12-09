package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/shapehost/shapebox/internal/labnetwork"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	base, e := filepath.EvalSymlinks(os.TempDir())
	if e != nil {
		panic(e)
	}
	d, e := os.MkdirTemp(base, "rotation-journal-")
	if e != nil {
		panic(e)
	}
	defer os.RemoveAll(d)
	key := filepath.Join(d, "key")
	os.WriteFile(key, []byte(strings.Repeat("d", 64)+"\n"), 0600)
	state := filepath.Join(d, "state")
	os.Mkdir(state, 0700)
	s, e := labnetwork.NewServer(labnetwork.Config{StateDirectory: state, CredentialFile: key, RunID: strings.Repeat("a", 32), PayloadBytes: 32768, MaxSequence: 200000, MaxConcurrency: 8})
	if e != nil {
		panic(e)
	}
	defer s.Close()
	q, e := labnetwork.NewRequest(strings.Repeat("a", 32), 1, 32768)
	if e != nil {
		panic(e)
	}
	secret, e := labnetwork.ReadSecret(key)
	if e != nil {
		panic(e)
	}
	auth, e := labnetwork.RequestMAC(q, secret)
	if e != nil {
		panic(e)
	}
	raw, _ := json.Marshal(q)
	request := httptest.NewRequest("POST", "/v1/exchange", bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", labnetwork.AuthorizationScheme+" "+auth)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, request)
	if w.Code != 200 {
		panic(fmt.Sprint(w.Code, w.Body.String()))
	}
	b, e := os.ReadFile(filepath.Join(state, "state.json"))
	if e != nil {
		panic(e)
	}
	fmt.Print(string(b))
}
