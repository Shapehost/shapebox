package checkpointpublication

import (
	"regexp"
	"strconv"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/snapshotexport"
)

const checkpointPrefixPattern = `^projects/[0-9a-f]{32}/checkpoints/[0-9a-f]{32}/`

var (
	checkpointChunkPattern = regexp.MustCompile(checkpointPrefixPattern + `chunks/(root|data|memory|state)/(0|[1-9][0-9]{0,5})-([0-9a-f]{64})$`)
	checkpointJSONPattern  = regexp.MustCompile(checkpointPrefixPattern + `(local-manifest|durable-v1)\.json$`)
)

// ObjectLimit admits only synthetic checkpoint publication keys and returns
// the maximum object length and, for chunks, the required SHA-256 digest.
// Production snapshotstore admission is independent of this offline format.
func ObjectLimit(key string) (int64, string, error) {
	if m := checkpointChunkPattern.FindStringSubmatch(key); m != nil {
		index, err := strconv.Atoi(m[2])
		limit := int64(snapshotexport.MaxChunks) * snapshotexport.ChunkBytes
		switch m[1] {
		case "memory":
			limit = 64 << 30 // runtimeprofile.Shape.Valid caps guest RAM at 65536 MiB.
		case "state":
			limit = checkpoint.MaxStateBytes
		}
		if err == nil && int64(index)*snapshotexport.ChunkBytes < limit {
			return snapshotexport.ChunkBytes, m[3], nil
		}
	}
	if m := checkpointJSONPattern.FindStringSubmatch(key); m != nil {
		if m[1] == "local-manifest" {
			return checkpoint.MaxManifestBytes, "", nil
		}
		return snapshotexport.MaxJSONBytes, "", nil
	}
	return 0, "", ErrInvalid
}

func publicationKey(project, id, suffix string) string {
	key := "projects/" + project + "/checkpoints/" + id + "/" + suffix
	if _, _, err := ObjectLimit(key); err != nil {
		return ""
	}
	return key
}

func chunkKey(project, id, role string, index int, digest string) string {
	return publicationKey(project, id, "chunks/"+role+"/"+strconv.Itoa(index)+"-"+digest)
}

func localKey(project, id string) string {
	return publicationKey(project, id, "local-manifest.json")
}

func manifestKey(project, id string) string {
	return publicationKey(project, id, "durable-v1.json")
}
