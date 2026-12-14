package snapshotstore

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpointpublication"
)

// Remote suspend remains disabled until guest memory is encrypted before
// upload and key management is ready. Even well-formed prototype objects
// must be refused by the ordinary disk snapshot transport.
func TestSnapshotStoreRefusesCheckpointObjects(t *testing.T) {
	s, f := newFixture(t)
	id := strings.Repeat("a", 32)
	prefix := "projects/" + id + "/checkpoints/" + id + "/"
	body := []byte("synthetic checkpoint bytes")
	digest := hash(body)
	for _, suffix := range []string{
		"chunks/root/0-" + digest, "chunks/data/0-" + digest,
		"chunks/memory/0-" + digest, "chunks/state/0-" + digest,
		"local-manifest.json", "durable-v1.json",
	} {
		key := prefix + suffix
		if _, _, err := checkpointpublication.ObjectLimit(key); err != nil {
			t.Fatal("invalid fixture", key, err)
		}
		input := bytes.NewReader(body)
		if err := s.PutIfAbsent(t.Context(), key, input, int64(len(body))); !errors.Is(err, ErrInvalid) || input.Len() != len(body) {
			t.Errorf("PUT %s: %v, unread bytes %d", suffix, err, input.Len())
		}
		if r, err := s.Open(t.Context(), key); r != nil || !errors.Is(err, ErrInvalid) {
			t.Errorf("GET %s: %v", suffix, err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gets != 0 || f.puts != 0 {
		t.Fatalf("checkpoint requests reached storage: %d GET, %d PUT", f.gets, f.puts)
	}
}
