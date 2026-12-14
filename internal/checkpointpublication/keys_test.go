package checkpointpublication

import (
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

func TestCheckpointObjectKeys(t *testing.T) {
	project, id, digest := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 64)
	prefix := "projects/" + project + "/checkpoints/" + id + "/"
	check := func(key, suffix string, limit int64, want string) {
		t.Helper()
		n, got, err := ObjectLimit(key)
		if key != prefix+suffix || err != nil || n != limit || got != want {
			t.Fatalf("key %q returned (%d, %q, %v)", key, n, got, err)
		}
	}
	check(localKey(project, id), "local-manifest.json", checkpoint.MaxManifestBytes, "")
	check(manifestKey(project, id), "durable-v1.json", snapshotexport.MaxJSONBytes, "")
	for _, role := range []string{"root", "data", "memory", "state"} {
		check(chunkKey(project, id, role, 0, digest), "chunks/"+role+"/0-"+digest, snapshotexport.ChunkBytes, digest)
	}
	check(chunkKey(project, id, "root", 131071, digest), "chunks/root/131071-"+digest, snapshotexport.ChunkBytes, digest)
	check(chunkKey(project, id, "memory", 8191, digest), "chunks/memory/8191-"+digest, snapshotexport.ChunkBytes, digest)
	check(chunkKey(project, id, "state", 7, digest), "chunks/state/7-"+digest, snapshotexport.ChunkBytes, digest)
	for _, bad := range []string{"", id[1:], id + "0", strings.ToUpper(id), id + "/..", "other"} {
		if localKey(project, bad) != "" || localKey(bad, id) != "" || manifestKey(project, bad) != "" ||
			manifestKey(bad, id) != "" || chunkKey(bad, id, "root", 0, digest) != "" || chunkKey(project, bad, "root", 0, digest) != "" {
			t.Errorf("accepted invalid identity %q", bad)
		}
	}
	for _, bad := range []string{chunkKey(project, id, "memory", 8192, digest),
		chunkKey(project, id, "state", 8, digest), chunkKey(project, id, "data", snapshotexport.MaxChunks, digest),
		chunkKey(project, id, "root", -1, digest), chunkKey(project, id, "extra", 0, digest), chunkKey(project, id, "../data", 0, digest),
		chunkKey(project, id, "data", 0, strings.ToUpper(digest)), chunkKey(project, id, "data", 0, digest[1:])} {
		if bad != "" {
			t.Errorf("constructed invalid key %q", bad)
		}
	}
	for _, key := range []string{"", "projects/" + project + "/chunks/raw/" + digest, prefix + "consumed.json",
		prefix + "local-manifest.json\n", prefix + "durable-v1Xjson", prefix + "../durable-v1.json",
		prefix + "chunks/data/+1-" + digest, prefix + "chunks/data/01-" + digest, prefix + "chunks/data/00-" + digest,
		prefix + "chunks/data/9999999999999999999999999-" + digest, prefix + "chunks/root/0-" + digest + "/"} {
		if n, got, err := ObjectLimit(key); err != ErrInvalid || n != 0 || got != "" {
			t.Errorf("accepted key %q", key)
		}
	}
}
