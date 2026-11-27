package nodeclient

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// A relay transport counts the bytes and connections it dials, by relay kind
// only, and is unchanged without an observer (OPS-10).
func TestRelayTrafficCounted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Write([]byte("0123456789"))
	}))
	defer srv.Close()

	plain := &http.Transport{}
	countRelayTraffic(plain, RelayDesktop)
	if plain.DialContext != nil {
		t.Fatal("transport changed without an observer")
	}

	var mu sync.Mutex
	received, sent := map[string]int{}, map[string]int{}
	conns := map[string]int{}
	SetRelayTrafficObserver(RelayTrafficObserver{
		Bytes: func(relay string, r, s int) {
			mu.Lock()
			received[relay] += r
			sent[relay] += s
			mu.Unlock()
		},
		Connections: func(relay string, d int) {
			mu.Lock()
			conns[relay] += d
			mu.Unlock()
		},
	})
	defer SetRelayTrafficObserver(RelayTrafficObserver{})
	tr := &http.Transport{}
	countRelayTraffic(tr, RelayTerminal)
	resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()
	mu.Lock()
	if conns[RelayTerminal] != 1 || received[RelayTerminal] < 10 || sent[RelayTerminal] == 0 || len(received) != 1 {
		t.Fatalf("open: conns %v received %v sent %v", conns, received, sent)
	}
	mu.Unlock()
	tr.CloseIdleConnections()
	mu.Lock()
	defer mu.Unlock()
	if conns[RelayTerminal] != 0 {
		t.Fatalf("closed: conns %v", conns)
	}
	// Only the observer-free path can leave a nil transport alone.
	countRelayTraffic(nil, RelayTerminal)
}
