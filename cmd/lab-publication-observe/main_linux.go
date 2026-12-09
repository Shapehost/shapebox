//go:build linux

// Observe one exact immutable upload chunk in the disposable local lab.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/publicationconfig"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

type chunk struct {
	Role   string `json:"role"`
	Index  int64  `json:"index"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}
type record struct {
	BackendFile string                       `json:"backend_file"`
	Publication machines.SnapshotPublication `json:"publication"`
	Chunk       chunk                        `json:"chunk"`
}

var hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var labPrefix = regexp.MustCompile(`^publication-worker/service-split-[0-9a-f]{12}$`)

func read(path string, out any) error {
	raw, err := config.ReadSecret(path)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(out); err != nil {
		return err
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing input")
	}
	return nil
}
func validate(r record, d publicationconfig.Destination, identity machines.PublicationBackend) error {
	p := r.Publication
	bound, err := d.Identity()
	if err != nil || bound != identity {
		return errors.New("destination identity differs")
	}
	if d.Endpoint != "http://127.0.0.1:8333" || d.Bucket != "ac-snapshot-lab" || d.Scope != "local" || !labPrefix.MatchString(d.Prefix) {
		return errors.New("not an isolated lab namespace")
	}
	if p.State != "pending" || !hex32.MatchString(p.ID) || !hex32.MatchString(p.OperationID) || p.Backend.ID != identity.ID || p.Backend.ConfigSHA256 != identity.ConfigSHA256 || p.Backend.Scope != identity.Scope || p.Source.Validate() != nil || p.Source.Root.Bytes+p.Source.Data.Bytes > 3<<30 || p.SourceManifestSHA256 != p.Source.SourceManifestSHA256 || p.ProjectID != p.Source.ProjectID || p.SnapshotID != p.Source.SnapshotID {
		return errors.New("invalid pending publication binding")
	}
	size := p.Source.Root.Bytes
	if r.Chunk.Role == "data" {
		size = p.Source.Data.Bytes
	} else if r.Chunk.Role != "root" {
		return errors.New("invalid chunk role")
	}
	if r.Chunk.Index < 0 || r.Chunk.Index >= (size-1)/snapshotexport.ChunkBytes+1 || !hex64.MatchString(r.Chunk.SHA256) {
		return errors.New("invalid chunk binding")
	}
	want := size - r.Chunk.Index*snapshotexport.ChunkBytes
	if want > snapshotexport.ChunkBytes {
		want = snapshotexport.ChunkBytes
	}
	if r.Chunk.Bytes != want {
		return errors.New("invalid chunk size")
	}
	return nil
}
func checkChunk(ctx context.Context, backend snapshotpublication.Backend, r record) (bool, error) {
	engine, err := snapshotpublication.New(backend)
	if err != nil {
		return false, err
	}
	absent := func() error {
		_, err := engine.Lookup(ctx, r.Publication.Source, r.Publication.ID)
		if errors.Is(err, snapshotpublication.ErrNotFound) {
			return nil
		}
		if err == nil {
			return errors.New("publication already complete; interruption boundary missed")
		}
		return err
	}
	if err = absent(); err != nil {
		return false, err
	}
	body, err := backend.Open(ctx, "projects/"+r.Publication.ProjectID+"/chunks/raw/"+r.Chunk.SHA256)
	if err != nil {
		if body != nil {
			body.Close()
		}
		if errors.Is(err, snapshotpublication.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	if body == nil {
		return false, errors.New("missing chunk body")
	}
	h := sha256.New()
	n, readErr := io.Copy(h, io.LimitReader(body, r.Chunk.Bytes+1))
	closeErr := body.Close()
	if readErr != nil {
		return false, readErr
	}
	if closeErr != nil {
		return false, closeErr
	}
	if err = ctx.Err(); err != nil {
		return false, err
	}
	if n != r.Chunk.Bytes || hex.EncodeToString(h.Sum(nil)) != r.Chunk.SHA256 {
		return false, errors.New("chunk content differs")
	}
	if err = absent(); err != nil {
		return false, err
	}
	return true, nil
}
func observe(ctx context.Context, backend snapshotpublication.Backend, r record) error {
	for {
		call, cancel := context.WithTimeout(ctx, 10*time.Second)
		found, err := checkChunk(call, backend, r)
		cancel()
		if err != nil {
			return err
		}
		if found {
			return nil
		}
		timer := time.NewTimer(200 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
func run() error {
	input := flag.String("record", "", "root-private observation record")
	timeout := flag.Int("timeout", 180, "maximum observation seconds (1..180)")
	flag.Parse()
	host, _ := os.Hostname()
	uuid, err := os.ReadFile("/sys/class/dmi/id/product_uuid")
	if err != nil || os.Geteuid() != 0 || host != "agents-cloud-m0-01" || strings.TrimSpace(strings.ToLower(string(uuid))) != "7d884427-4524-4109-a73b-fc847229a72d" {
		return errors.New("wrong lab identity")
	}
	if *timeout < 1 || *timeout > 180 || flag.NArg() != 0 {
		return errors.New("invalid observation timeout or arguments")
	}
	var r record
	if err = read(*input, &r); err != nil {
		return err
	}
	var f publicationconfig.File
	if err = read(r.BackendFile, &f); err != nil {
		return err
	}
	identity, err := publicationconfig.ReadIdentity(r.BackendFile)
	if err != nil {
		return err
	}
	if err = validate(r, f.Destination, identity); err != nil {
		return err
	}
	actual, store, err := publicationconfig.Load(r.BackendFile)
	if err != nil {
		return err
	}
	defer store.Close()
	if actual != identity {
		return errors.New("backend identity changed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeout)*time.Second)
	defer cancel()
	if err = observe(ctx, store, r); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"completed": true, "publication_id": r.Publication.ID, "chunk_sha256": r.Chunk.SHA256, "chunk_bytes": r.Chunk.Bytes, "manifest_absent": true})
}
func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "lab publication observation failed")
		os.Exit(1)
	}
}
