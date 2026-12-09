//go:build linux

// Exact-key disposal for an isolated canceled lab publication, never product GC.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/publicationconfig"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

type record struct {
	BackendFile              string                       `json:"backend_file"`
	Publication              machines.SnapshotPublication `json:"publication"`
	ChunkSHA256              []string                     `json:"chunk_sha256"`
	FirstObservedChunkSHA256 string                       `json:"first_observed_chunk_sha256"`
}

var hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var prefix = regexp.MustCompile(`^publication-worker/(service-split-[0-9a-f]{12})$`)

func read(path string, value any) error {
	if !strings.HasPrefix(path, "/") {
		return errors.New("absolute protected file required")
	}
	before, e := os.Lstat(path)
	if e != nil {
		return e
	}
	owner, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || before.Mode().Perm()&0077 != 0 || owner.Uid != 0 {
		return errors.New("unsafe protected file")
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	after, e := f.Stat()
	if e != nil {
		return e
	}
	current, ok := after.Sys().(*syscall.Stat_t)
	if !ok || !os.SameFile(before, after) || !after.Mode().IsRegular() || after.Mode().Perm()&0077 != 0 || current.Uid != 0 {
		return errors.New("protected file changed")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil || len(raw) == 0 || len(raw) > 65536 {
		return errors.New("protected file exceeds bound")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if e = decoder.Decode(value); e != nil {
		return e
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing input")
	}
	return nil
}
func validate(r record, d publicationconfig.Destination, identity machines.PublicationBackend) ([]string, error) {
	bound, e := d.Identity()
	match := prefix.FindStringSubmatch(d.Prefix)
	if e != nil || bound != identity || len(match) != 2 || d.ID != "local-lab-"+match[1] || d.Endpoint != "http://127.0.0.1:8333" || d.Bucket != "ac-snapshot-lab" || d.Scope != "local" {
		return nil, errors.New("not an isolated lab destination")
	}
	p := r.Publication
	if p.State != "canceled_dispatched" || !p.RemoteCleanupRequired || !hex32.MatchString(p.ID) || !hex32.MatchString(p.OperationID) || !hex32.MatchString(p.CancelOperationID) || p.CancelOperationID == p.OperationID || p.DispatchStartedAt == nil || p.CanceledAt == nil || p.CanceledAt.Before(p.CreatedAt) || p.Source.Validate() != nil || p.Source.Root.Bytes+p.Source.Data.Bytes > 3<<30 || p.ProjectID != p.Source.ProjectID || p.SnapshotID != p.Source.SnapshotID || p.SourceManifestSHA256 != p.Source.SourceManifestSHA256 || p.Backend.ID != identity.ID || p.Backend.ConfigSHA256 != identity.ConfigSHA256 || p.Backend.Scope != identity.Scope {
		return nil, errors.New("invalid canceled publication binding")
	}
	if len(r.ChunkSHA256) == 0 || len(r.ChunkSHA256) > 384 || !hex64.MatchString(r.FirstObservedChunkSHA256) {
		return nil, errors.New("invalid exact chunk set")
	}
	seen := map[string]bool{}
	chunks := make([]string, 0, len(r.ChunkSHA256))
	for _, hash := range r.ChunkSHA256 {
		if !hex64.MatchString(hash) || seen[hash] {
			return nil, errors.New("invalid or repeated chunk")
		}
		seen[hash] = true
		chunks = append(chunks, "projects/"+p.ProjectID+"/chunks/raw/"+hash)
	}
	if !seen[r.FirstObservedChunkSHA256] {
		return nil, errors.New("observed chunk absent from exact set")
	}
	sort.Strings(chunks)
	return append([]string{"projects/" + p.ProjectID + "/publications/" + p.ID + "/manifest-v1.json"}, chunks...), nil
}

type opener interface {
	Open(context.Context, string) (io.ReadCloser, error)
}
type deleteKey func(context.Context, string) error

func cleanup(ctx context.Context, store opener, remove deleteKey, keys []string) (int, error) {
	present := 0
	for _, key := range keys {
		body, e := store.Open(ctx, key)
		exists := e == nil
		if body != nil {
			if closeErr := body.Close(); closeErr != nil {
				return present, closeErr
			}
		}
		if e != nil && !errors.Is(e, snapshotpublication.ErrNotFound) {
			return present, e
		}
		if exists && body == nil {
			return present, errors.New("missing object body")
		}
		if e = remove(ctx, key); e != nil {
			return present, e
		}
		body, e = store.Open(ctx, key)
		if body != nil {
			body.Close()
		}
		if !errors.Is(e, snapshotpublication.ErrNotFound) {
			return present, errors.New("object remains readable after cleanup")
		}
		if exists {
			present++
		}
	}
	return present, nil
}
func run() error {
	input := flag.String("record", "", "root-private exact cleanup record")
	flag.Parse()
	host, _ := os.Hostname()
	uuid, e := os.ReadFile("/sys/class/dmi/id/product_uuid")
	if e != nil || os.Geteuid() != 0 || host != "agents-cloud-m0-01" || strings.TrimSpace(strings.ToLower(string(uuid))) != "7d884427-4524-4109-a73b-fc847229a72d" || flag.NArg() != 0 {
		return errors.New("wrong lab identity or arguments")
	}
	var r record
	if e = read(*input, &r); e != nil {
		return e
	}
	var f publicationconfig.File
	if e = read(r.BackendFile, &f); e != nil {
		return e
	}
	identity, e := publicationconfig.ReadIdentity(r.BackendFile)
	if e != nil {
		return e
	}
	keys, e := validate(r, f.Destination, identity)
	if e != nil {
		return e
	}
	actual, store, e := publicationconfig.Load(r.BackendFile)
	if e != nil {
		return e
	}
	defer store.Close()
	if actual != identity {
		return errors.New("backend identity changed")
	}
	var secret struct {
		Access string `json:"access_key_id"`
		Secret string `json:"secret_access_key"`
		Token  string `json:"session_token,omitempty"`
	}
	if e = read(f.CredentialsFile, &secret); e != nil {
		return e
	}
	credentials := aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: secret.Access, SecretAccessKey: secret.Secret, SessionToken: secret.Token}, nil
	})
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}
	d := f.Destination
	api := s3.New(s3.Options{Region: d.Region, Credentials: credentials, BaseEndpoint: aws.String(d.Endpoint), UsePathStyle: true, HTTPClient: client, RetryMaxAttempts: 1})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	removed, e := cleanup(ctx, store, func(ctx context.Context, key string) error {
		_, err := api.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(d.Bucket), Key: aws.String(d.Prefix + "/" + key)})
		return err
	}, keys)
	if e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"completed": true, "cleanup_completed": true, "publication_id": r.Publication.ID, "known_keys_checked": len(keys), "existing_objects_deleted": removed, "off_host": false, "remote_reconstruction_verified": false})
}
func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "lab canceled publication cleanup failed")
		os.Exit(1)
	}
}
