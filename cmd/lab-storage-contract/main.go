//go:build linux

// lab-storage-contract exercises a disposable loopback S3 service in the named
// M0 VM. It is not a control-plane publication command or off-host qualification.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/internal/snapshotstore"
	"golang.org/x/sys/unix"
)

const endpoint = "http://127.0.0.1:8333"
const bucket = "ac-snapshot-lab"
const region = "us-east-1"
const labHost = "agents-cloud-m0-01"
const labUUID = "7d884427-4524-4109-a73b-fc847229a72d"
const project = "lab-contract"

var idPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

type record struct {
	Version int                       `json:"version"`
	RunID   string                    `json:"run_id"`
	Source  snapshotexport.SourceSpec `json:"source"`
}
type report struct {
	Version          int             `json:"version"`
	Scope            string          `json:"scope"`
	Mode             string          `json:"mode"`
	RunID            string          `json:"run_id,omitempty"`
	Passed           bool            `json:"passed"`
	Checks           map[string]bool `json:"checks,omitempty"`
	ManifestSHA256   string          `json:"manifest_sha256,omitempty"`
	RootSHA256       string          `json:"root_sha256,omitempty"`
	DataSHA256       string          `json:"data_sha256,omitempty"`
	OwnedObjectCount int             `json:"owned_object_count,omitempty"`
	CrashAfterObject bool            `json:"crash_after_object,omitempty"`
	ErrorCode        string          `json:"error_code,omitempty"`
	Seconds          float64         `json:"seconds"`
}

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func identity(run, purpose string) string {
	return digest([]byte("lab-storage-contract-v1:" + run + ":" + purpose))[:32]
}
func manifestKey(id string) string {
	return "projects/" + project + "/publications/" + id + "/manifest-v1.json"
}
func chunkKey(hash string) string { return "projects/" + project + "/chunks/raw/" + hash }
func prefix(r record) string      { return "lab-contract/" + r.RunID }
func fixture(run string, negative bool) (snapshotexport.SourceSpec, []byte, []byte) {
	tag := "positive"
	if negative {
		tag = "negative"
	}
	root := make([]byte, int(snapshotexport.ChunkBytes)+4096)
	for i := int(snapshotexport.ChunkBytes); i < len(root); i++ {
		root[i] = byte(1 + (i+len(tag))%251)
	}
	copy(root[int(snapshotexport.ChunkBytes):], []byte("root-"+tag+"-"+run))
	data := make([]byte, 1<<20)
	for i := range data {
		data[i] = byte(1 + (i*17+len(tag))%251)
	}
	copy(data, []byte("data-"+tag+"-"+run))
	spec := snapshotexport.SourceSpec{ProjectID: project, SnapshotID: identity(run, "snapshot-"+tag), Root: snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: digest(root)}, Data: snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: digest(data)}}
	binding, _ := json.Marshal(struct {
		Version                    int
		Run, Tag, RootSHA, DataSHA string
		RootBytes, DataBytes       int64
	}{1, run, tag, spec.Root.SHA256, spec.Data.SHA256, spec.Root.Bytes, spec.Data.Bytes})
	spec.SourceManifestSHA256 = digest(binding)
	return spec, root, data
}
func labGate() error {
	if os.Geteuid() != 0 {
		return errors.New("root_required")
	}
	host, e := os.Hostname()
	if e != nil || host != labHost {
		return errors.New("lab_identity_mismatch")
	}
	raw, e := os.ReadFile("/sys/class/dmi/id/product_uuid")
	if e != nil || strings.ToLower(strings.TrimSpace(string(raw))) != labUUID {
		return errors.New("lab_identity_mismatch")
	}
	return nil
}
func openParent(path string) (int, string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return -1, "", errors.New("invalid_record_path")
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) == 0 || parts[len(parts)-1] == "" {
		return -1, "", errors.New("invalid_record_path")
	}
	fd, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return -1, "", errors.New("record_parent_unavailable")
	}
	for _, part := range parts[:len(parts)-1] {
		next, err := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		unix.Close(fd)
		if err != nil {
			return -1, "", errors.New("unsafe_record_parent")
		}
		fd = next
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 {
			unix.Close(fd)
			return -1, "", errors.New("unsafe_record_parent")
		}
	}
	return fd, parts[len(parts)-1], nil
}
func readRecordAt(parent int, name string) (record, error) {
	var r record
	fd, e := unix.Openat(parent, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return r, e
	}
	f := os.NewFile(uintptr(fd), "lab-contract-record")
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Nlink != 1 || st.Size < 1 || st.Size > 65536 {
		return r, errors.New("unsafe_record_file")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil || len(raw) > 65536 {
		return r, errors.New("invalid_record")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&r) != nil || decoder.Decode(&struct{}{}) != io.EOF || r.Version != 1 || !idPattern.MatchString(r.RunID) {
		return record{}, errors.New("invalid_record")
	}
	canonical, _ := json.Marshal(r)
	canonical = append(canonical, '\n')
	if !bytes.Equal(raw, canonical) {
		return record{}, errors.New("noncanonical_record")
	}
	expected, _, _ := fixture(r.RunID, false)
	if r.Source != expected {
		return record{}, errors.New("record_source_mismatch")
	}
	return r, nil
}
func loadRecord(path string, create bool) (record, error) {
	parent, name, e := openParent(path)
	if e != nil {
		return record{}, e
	}
	defer unix.Close(parent)
	r, e := readRecordAt(parent, name)
	if e == nil {
		return r, nil
	}
	if !errors.Is(e, unix.ENOENT) || !create {
		return record{}, errors.New("record_unavailable_or_invalid")
	}
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return record{}, errors.New("identity_generation_failed")
	}
	r = record{Version: 1, RunID: hex.EncodeToString(nonce[:])}
	r.Source, _, _ = fixture(r.RunID, false)
	raw, _ := json.Marshal(r)
	raw = append(raw, '\n')
	fd, e := unix.Openat(parent, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if errors.Is(e, unix.EEXIST) {
		return readRecordAt(parent, name)
	}
	if e != nil {
		return record{}, errors.New("record_creation_failed")
	}
	f := os.NewFile(uintptr(fd), "lab-contract-record")
	if e = f.Chmod(0600); e == nil {
		var n int
		n, e = f.Write(raw)
		if e == nil && n != len(raw) {
			e = io.ErrShortWrite
		}
	}
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil || closeErr != nil || unix.Fsync(parent) != nil {
		return record{}, errors.New("record_persistence_failed")
	}
	return r, nil
}
func credentials() (aws.CredentialsProvider, error) {
	access, secret, token := os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"), os.Getenv("AWS_SESSION_TOKEN")
	if access == "" || secret == "" {
		return nil, errors.New("credentials_unavailable")
	}
	return aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: access, SecretAccessKey: secret, SessionToken: token, Source: "explicit-lab-environment"}, nil
	}), nil
}
func rawClient(creds aws.CredentialsProvider) *s3.Client {
	transport := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, ResponseHeaderTimeout: 5 * time.Second, MaxConnsPerHost: 2, MaxIdleConnsPerHost: 2, IdleConnTimeout: 10 * time.Second}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect_denied") }}
	return s3.New(s3.Options{Region: region, Credentials: creds, BaseEndpoint: aws.String(endpoint), UsePathStyle: true, RetryMaxAttempts: 1, HTTPClient: client, RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired, ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired})
}
func cleanCode(e error) string {
	if e == nil {
		return ""
	}
	if errors.Is(e, snapshotpublication.ErrNotFound) {
		return "publication_or_object_not_found"
	}
	if errors.Is(e, context.DeadlineExceeded) {
		return "deadline_exceeded"
	}
	if errors.Is(e, context.Canceled) {
		return "canceled"
	}
	return "contract_check_failed"
}
func emit(r report) { json.NewEncoder(os.Stdout).Encode(r) }

type crashBackend struct {
	snapshotpublication.Backend
	r     *report
	armed bool
}

func (b *crashBackend) PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64) error {
	e := b.Backend.PutIfAbsent(ctx, key, body, size)
	if e == nil && b.armed && strings.Contains(key, "/chunks/raw/") {
		b.r.CrashAfterObject = true
		b.r.Passed = false
		emit(*b.r)
		os.Exit(77)
	}
	return e
}

type output []byte

func (o output) WriteAt(b []byte, offset int64) (int, error) {
	if offset < 0 || offset > int64(len(o)) || int64(len(b)) > int64(len(o))-offset {
		return 0, io.ErrShortWrite
	}
	return copy(o[int(offset):], b), nil
}
func verify(ctx context.Context, e *snapshotpublication.Engine, r record, rep *report) error {
	p, err := e.Verify(ctx, r.Source, r.RunID)
	if err != nil {
		return err
	}
	rep.Checks["all_objects_and_full_digests_verified"] = true
	_, wantRoot, wantData := fixture(r.RunID, false)
	gotRoot := output(bytes.Repeat([]byte{0xaa}, len(wantRoot)))
	gotData := output(bytes.Repeat([]byte{0xbb}, len(wantData)))
	restored, err := e.RestoreToScratch(ctx, r.Source, r.RunID, gotRoot, gotData)
	if err != nil {
		return err
	}
	if restored.ManifestSHA256 != p.ManifestSHA256 || !bytes.Equal(gotRoot, wantRoot) || !bytes.Equal(gotData, wantData) {
		return errors.New("restored_bytes_mismatch")
	}
	rep.Checks["reconstruction_matches_fixture"] = true
	rep.Checks["zero_extents_overwrite_nonzero_scratch"] = true
	rep.ManifestSHA256 = p.ManifestSHA256
	return nil
}
func ownedKeys(r record) ([]string, map[string][]byte, error) {
	keys := []string{manifestKey(r.RunID), manifestKey(identity(r.RunID, "negative-publication")), manifestKey(identity(r.RunID, "conditional")), manifestKey(identity(r.RunID, "wrong-checksum"))}
	chunks := map[string][]byte{}
	for _, negative := range []bool{false, true} {
		spec, root, data := fixture(r.RunID, negative)
		_, e := snapshotexport.Scan(context.Background(), spec, bytes.NewReader(root), bytes.NewReader(data), func(_ context.Context, c snapshotexport.Chunk, raw []byte) error {
			k := chunkKey(c.Extent.SHA256)
			keys = append(keys, k)
			chunks[k] = append([]byte(nil), raw...)
			return nil
		})
		if e != nil {
			return nil, nil, e
		}
	}
	sort.Strings(keys)
	unique := keys[:0]
	for _, k := range keys {
		if len(unique) == 0 || k != unique[len(unique)-1] {
			unique = append(unique, k)
		}
	}
	return unique, chunks, nil
}
func deleteOwned(ctx context.Context, client *s3.Client, r record, key string, allowed map[string]bool) error {
	if !allowed[key] {
		return errors.New("unowned_object_refused")
	}
	_, e := client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: aws.String(prefix(r) + "/" + key)})
	if e != nil {
		return errors.New("owned_delete_failed")
	}
	return nil
}
func overwriteOwned(ctx context.Context, client *s3.Client, r record, key string, raw []byte, allowed map[string]bool, checksum string) error {
	if !allowed[key] || len(raw) < 1 || len(raw) > snapshotexport.MaxJSONBytes {
		return errors.New("unowned_object_refused")
	}
	if checksum == "" {
		sum := sha256.Sum256(raw)
		checksum = base64.StdEncoding.EncodeToString(sum[:])
	}
	_, e := client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String(prefix(r) + "/" + key), Body: bytes.NewReader(raw), ContentLength: aws.Int64(int64(len(raw))), ChecksumSHA256: aws.String(checksum)})
	return e
}
func absence(ctx context.Context, store *snapshotstore.Store, key string) bool {
	body, e := store.Open(ctx, key)
	if body != nil {
		body.Close()
	}
	return errors.Is(e, snapshotpublication.ErrNotFound)
}
func negative(ctx context.Context, store *snapshotstore.Store, client *s3.Client, engine *snapshotpublication.Engine, r record, rep *report) error {
	keys, chunks, e := ownedKeys(r)
	if e != nil {
		return e
	}
	allowed := map[string]bool{}
	for _, key := range keys {
		allowed[key] = true
	}
	// Only negative-specific objects are changed. The positive publication shares
	// the zero extent representation but none of these raw payload digests.
	positiveKeys := map[string]bool{}
	posSpec, posRoot, posData := fixture(r.RunID, false)
	_, e = snapshotexport.Scan(ctx, posSpec, bytes.NewReader(posRoot), bytes.NewReader(posData), func(_ context.Context, c snapshotexport.Chunk, _ []byte) error {
		positiveKeys[chunkKey(c.Extent.SHA256)] = true
		return nil
	})
	if e != nil {
		return e
	}
	if _, e = engine.Verify(ctx, r.Source, r.RunID); e != nil {
		return e
	}
	conditional := manifestKey(identity(r.RunID, "conditional"))
	wrong := manifestKey(identity(r.RunID, "wrong-checksum"))
	for _, key := range []string{conditional, wrong} {
		if e = deleteOwned(ctx, client, r, key, allowed); e != nil {
			return e
		}
	}
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, raw := range [][]byte{[]byte("conditional-marker-one"), []byte("conditional-marker-two")} {
		wg.Add(1)
		go func(raw []byte) {
			defer wg.Done()
			results <- store.PutIfAbsent(ctx, conditional, bytes.NewReader(raw), int64(len(raw)))
		}(raw)
	}
	wg.Wait()
	close(results)
	success, conflict := 0, 0
	for err := range results {
		if err == nil {
			success++
		} else if errors.Is(err, snapshotpublication.ErrConflict) {
			conflict++
		} else {
			return errors.New("conditional_write_error")
		}
	}
	if success != 1 || conflict != 1 {
		return errors.New("conditional_exclusion_failed")
	}
	body, e := store.Open(ctx, conditional)
	if e != nil {
		return e
	}
	winner, e := io.ReadAll(io.LimitReader(body, 128))
	body.Close()
	if e != nil || (string(winner) != "conditional-marker-one" && string(winner) != "conditional-marker-two") {
		return errors.New("conditional_winner_corrupt")
	}
	rep.Checks["concurrent_conditional_put_one_winner"] = true
	wrongDigest := base64.StdEncoding.EncodeToString(make([]byte, 32))
	e = overwriteOwned(ctx, client, r, wrong, []byte("checksum-rejection-fixture"), allowed, wrongDigest)
	var response *smithyhttp.ResponseError
	if e == nil || !errors.As(e, &response) || response.HTTPStatusCode() != 400 || !absence(ctx, store, wrong) {
		return errors.New("wrong_checksum_not_rejected")
	}
	rep.Checks["wrong_checksum_rejected_without_object"] = true
	negSpec, root, data := fixture(r.RunID, true)
	negID := identity(r.RunID, "negative-publication")
	var negativeRaw []string
	_, e = snapshotexport.Scan(ctx, negSpec, bytes.NewReader(root), bytes.NewReader(data), func(_ context.Context, c snapshotexport.Chunk, _ []byte) error {
		k := chunkKey(c.Extent.SHA256)
		if positiveKeys[k] {
			return errors.New("negative_fixture_shares_positive_object")
		}
		negativeRaw = append(negativeRaw, k)
		return nil
	})
	if e != nil || len(negativeRaw) != 2 {
		return errors.New("invalid_negative_fixture")
	}
	for _, key := range append([]string{manifestKey(negID)}, negativeRaw...) {
		if e = deleteOwned(ctx, client, r, key, allowed); e != nil {
			return e
		}
	}
	if _, e = engine.Publish(ctx, negSpec, negID, bytes.NewReader(root), bytes.NewReader(data)); e != nil {
		return e
	}
	corruptedKey := negativeRaw[0]
	corrupt := append([]byte(nil), chunks[corruptedKey]...)
	corrupt[len(corrupt)/2] ^= 0x80
	if e = overwriteOwned(ctx, client, r, corruptedKey, corrupt, allowed, ""); e != nil {
		return errors.New("negative_corruption_write_failed")
	}
	if _, e = engine.Verify(ctx, negSpec, negID); !errors.Is(e, snapshotexport.ErrIntegrity) {
		return errors.New("corrupt_object_not_rejected_by_integrity_check")
	}
	rep.Checks["same_length_corruption_rejected"] = true
	if e = overwriteOwned(ctx, client, r, corruptedKey, chunks[corruptedKey], allowed, ""); e != nil {
		return errors.New("negative_repair_failed")
	}
	if _, e = engine.Verify(ctx, negSpec, negID); e != nil {
		return errors.New("negative_repair_not_verified")
	}
	missingKey := negativeRaw[1]
	if e = deleteOwned(ctx, client, r, missingKey, allowed); e != nil {
		return e
	}
	if _, e = engine.Verify(ctx, negSpec, negID); !errors.Is(e, snapshotpublication.ErrNotFound) {
		return errors.New("missing_object_not_rejected")
	}
	rep.Checks["missing_referenced_object_rejected"] = true
	if e = overwriteOwned(ctx, client, r, missingKey, chunks[missingKey], allowed, ""); e != nil {
		return errors.New("negative_restore_failed")
	}
	if _, e = engine.Verify(ctx, negSpec, negID); e != nil {
		return errors.New("negative_restore_not_verified")
	}
	if _, e = engine.Verify(ctx, r.Source, r.RunID); e != nil {
		return errors.New("positive_publication_changed")
	}
	rep.Checks["positive_publication_preserved"] = true
	return nil
}
func cleanup(ctx context.Context, store *snapshotstore.Store, client *s3.Client, r record, rep *report) error {
	keys, _, e := ownedKeys(r)
	if e != nil {
		return e
	}
	allowed := map[string]bool{}
	for _, key := range keys {
		allowed[key] = true
	}
	for _, key := range keys {
		if e = deleteOwned(ctx, client, r, key, allowed); e != nil {
			return e
		}
		if !absence(ctx, store, key) {
			return errors.New("owned_cleanup_not_verified")
		}
	}
	rep.OwnedObjectCount = len(keys)
	rep.Checks["only_derived_owned_keys_deleted"] = true
	rep.Checks["all_owned_keys_absent"] = true
	return nil
}
func run(mode, path string, crash bool, rep *report) error {
	if mode != "prepare" && mode != "verify" && mode != "negative" && mode != "cleanup" {
		return errors.New("invalid_mode")
	}
	if crash && mode != "prepare" {
		return errors.New("invalid_crash_mode")
	}
	if e := labGate(); e != nil {
		return e
	}
	r, e := loadRecord(path, mode == "prepare")
	if e != nil {
		return e
	}
	rep.RunID = r.RunID
	rep.RootSHA256 = r.Source.Root.SHA256
	rep.DataSHA256 = r.Source.Data.SHA256
	creds, e := credentials()
	if e != nil {
		return e
	}
	store, e := snapshotstore.New(snapshotstore.Config{Bucket: bucket, Prefix: prefix(r), Region: region, Endpoint: endpoint, AllowLoopbackHTTP: true, RequestTimeout: 10 * time.Second}, creds)
	if e != nil {
		return errors.New("backend_configuration_failed")
	}
	defer store.Close()
	var backend snapshotpublication.Backend = store
	if crash {
		backend = &crashBackend{Backend: store, r: rep, armed: true}
	}
	engine, e := snapshotpublication.New(backend)
	if e != nil {
		return errors.New("engine_configuration_failed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	switch mode {
	case "prepare":
		spec, root, data := fixture(r.RunID, false)
		published, err := engine.Publish(ctx, spec, r.RunID, bytes.NewReader(root), bytes.NewReader(data))
		if err != nil {
			return err
		}
		rep.ManifestSHA256 = published.ManifestSHA256
		rep.Checks["manifest_published_after_verified_objects"] = true
		return verify(ctx, engine, r, rep)
	case "verify":
		return verify(ctx, engine, r, rep)
	case "negative":
		return negative(ctx, store, rawClient(creds), engine, r, rep)
	case "cleanup":
		return cleanup(ctx, store, rawClient(creds), r, rep)
	}
	return errors.New("invalid_mode")
}
func main() {
	mode := flag.String("mode", "", "prepare, verify, negative or cleanup")
	path := flag.String("record", "", "absolute private record path; parent must already exist")
	crash := flag.Bool("crash-after-object1", false, "exit77 after first successful raw object PUT")
	compressed := flag.Bool("compressed-v2", false, "explicit mixed v2 codec contract; separate immutable record mode")
	flag.Parse()
	started := time.Now()
	rep := report{Version: 1, Scope: "local_storage_contract_only", Mode: *mode, Checks: map[string]bool{}}
	var e error
	if *compressed {
		e = runCompressed(*mode, *path, *crash, &rep)
	} else {
		e = run(*mode, *path, *crash, &rep)
	}
	rep.Seconds = time.Since(started).Seconds()
	rep.Passed = e == nil
	rep.ErrorCode = cleanCode(e)
	emit(rep)
	if e != nil {
		os.Exit(1)
	}
}
