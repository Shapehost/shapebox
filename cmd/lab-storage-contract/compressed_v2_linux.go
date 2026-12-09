//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
	"github.com/shapehost/shapebox/internal/snapshotstore"
	"golang.org/x/sys/unix"
)

type compressedPlan struct {
	Version        int                       `json:"version"`
	ID             string                    `json:"id"`
	Source         snapshotexport.SourceSpec `json:"source"`
	ManifestSHA256 string                    `json:"manifest_sha256"`
}
type compressedRecord struct {
	Version        int              `json:"version"`
	Mode           string           `json:"mode"`
	RunID          string           `json:"run_id"`
	EncoderProfile string           `json:"encoder_profile"`
	Publications   []compressedPlan `json:"publications"`
	OwnedKeys      []string         `json:"owned_keys"`
}

func compressedFixture(run string, negative bool) (snapshotexport.SourceSpec, []byte, []byte) {
	projectID := "lab-contract-v2-positive"
	if negative {
		projectID = "lab-contract-v2-negative"
	}
	root := make([]byte, 2*int(snapshotexport.ChunkBytes))
	copy(root[int(snapshotexport.ChunkBytes):], bytes.Repeat([]byte("compressed-"+run), int(snapshotexport.ChunkBytes)/43+1))
	data := make([]byte, int(snapshotexport.ChunkBytes))
	for offset := 0; offset < len(data); offset += 32 {
		block := digest([]byte(run + ":" + strconv.Itoa(offset/32)))
		decoded, _ := hex.DecodeString(block)
		copy(data[offset:], decoded)
	}
	spec := snapshotexport.SourceSpec{ProjectID: projectID, SnapshotID: identity(run, projectID), SourceManifestSHA256: digest([]byte("mixed-v2:" + run + ":" + projectID)), Root: snapshotexport.DiskSpec{Bytes: int64(len(root)), SHA256: digest(root)}, Data: snapshotexport.DiskSpec{Bytes: int64(len(data)), SHA256: digest(data)}}
	return spec, root, data
}
func compressedManifestKey(p compressedPlan) string {
	return "projects/" + p.Source.ProjectID + "/publications/" + p.ID + "/manifest-v1.json"
}
func compressedOwnedPlan(ctx context.Context, run string) (compressedRecord, error) {
	r := compressedRecord{Version: 2, Mode: "compressed-v2", RunID: run, EncoderProfile: snapshotexport.EncoderProfileV2}
	if !idPattern.MatchString(run) {
		return r, errors.New("invalid_run")
	}
	keys := map[string]bool{}
	for _, version := range []int{1, 2, 2} {
		negative := len(r.Publications) == 2
		s, root, data := compressedFixture(run, negative)
		p := compressedPlan{Version: version, ID: identity(run, s.ProjectID+":"+strconv.Itoa(version)), Source: s}
		if version == 1 {
			m, e := snapshotexport.Scan(ctx, s, bytes.NewReader(root), bytes.NewReader(data), func(_ context.Context, c snapshotexport.Chunk, _ []byte) error {
				keys["projects/"+s.ProjectID+"/chunks/raw/"+c.Extent.SHA256] = true
				return nil
			})
			if e != nil {
				return r, e
			}
			p.ManifestSHA256, _ = m.SHA256()
		} else {
			encodings := map[string]bool{}
			m, e := snapshotexport.ScanV2(ctx, snapshotexport.EncoderProfileV2, s, bytes.NewReader(root), bytes.NewReader(data), func(_ context.Context, c snapshotexport.ChunkV2, _ []byte) error {
				keys["projects/"+s.ProjectID+"/chunks/"+c.Extent.Encoding+"/"+c.Extent.StoredSHA256] = true
				return nil
			})
			if e != nil {
				return r, e
			}
			for _, d := range []snapshotexport.DiskV2{m.Root, m.Data} {
				for _, extent := range d.Extents {
					encodings[extent.Encoding] = true
				}
			}
			if len(encodings) != 3 || !encodings["raw"] || !encodings["gzip"] || !encodings["zero"] {
				return r, errors.New("mixed_encoding_fixture_failed")
			}
			p.ManifestSHA256, _ = m.SHA256()
		}
		keys[compressedManifestKey(p)] = true
		r.Publications = append(r.Publications, p)
	}
	for key := range keys {
		r.OwnedKeys = append(r.OwnedKeys, key)
	}
	sort.Strings(r.OwnedKeys)
	return r, nil
}
func loadCompressedRecord(ctx context.Context, path string, create bool) (compressedRecord, error) {
	var r compressedRecord
	parent, name, err := openParent(path)
	if err != nil {
		return r, err
	}
	defer unix.Close(parent)
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) && create {
		var nonce [16]byte
		if _, err = rand.Read(nonce[:]); err != nil {
			return r, err
		}
		r, err = compressedOwnedPlan(ctx, hex.EncodeToString(nonce[:]))
		if err != nil {
			return r, err
		}
		raw, _ := json.Marshal(r)
		raw = append(raw, '\n')
		fd, err = unix.Openat(parent, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if err != nil {
			return r, err
		}
		f := os.NewFile(uintptr(fd), "compressed-contract-record")
		var written int
		written, err = f.Write(raw)
		if err == nil && written != len(raw) {
			err = io.ErrShortWrite
		}
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err == nil {
			err = closeErr
		}
		if err == nil {
			err = unix.Fsync(parent)
		}
		return r, err
	}
	if err != nil {
		return r, err
	}
	f := os.NewFile(uintptr(fd), "compressed-contract-record")
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Nlink != 1 || st.Size < 1 || st.Size > 65536 {
		return r, errors.New("unsafe_record")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil || len(raw) > 65536 {
		return r, errors.New("invalid_record")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&r) != nil || decoder.Decode(&struct{}{}) != io.EOF || r.Version != 2 || r.Mode != "compressed-v2" || r.EncoderProfile != snapshotexport.EncoderProfileV2 {
		return r, errors.New("cross_mode_or_invalid_record")
	}
	expected, err := compressedOwnedPlan(ctx, r.RunID)
	if err != nil {
		return r, err
	}
	canonical, _ := json.Marshal(expected)
	canonical = append(canonical, '\n')
	if !bytes.Equal(canonical, raw) {
		return r, errors.New("owned_plan_mismatch")
	}
	return r, nil
}

type plannedCompressedBackend struct {
	snapshotpublication.Backend
	allowed map[string]bool
}

func (b plannedCompressedBackend) PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64) error {
	if !b.allowed[key] {
		return errors.New("unplanned_object_refused")
	}
	return b.Backend.PutIfAbsent(ctx, key, body, size)
}
func (b plannedCompressedBackend) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	if !b.allowed[key] {
		return nil, errors.New("unplanned_object_refused")
	}
	return b.Backend.Open(ctx, key)
}

type lostCompressedReply struct{ snapshotpublication.Backend }

func (b lostCompressedReply) PutIfAbsent(ctx context.Context, key string, body io.Reader, size int64) error {
	if err := b.Backend.PutIfAbsent(ctx, key, body, size); err != nil {
		return err
	}
	return errors.New("injected_success_reply_loss")
}

type forbiddenCompressedOutput struct{ writes int }

func (w *forbiddenCompressedOutput) WriteAt(b []byte, _ int64) (int, error) {
	w.writes++
	return len(b), nil
}
func verifyCompressed(ctx context.Context, engine *snapshotpublication.Engine, p compressedPlan, run string) error {
	s, root, data := compressedFixture(run, p.Source.ProjectID == "lab-contract-v2-negative")
	if s != p.Source {
		return errors.New("fixture_changed")
	}
	outRoot, outData := output(bytes.Repeat([]byte{0xaa}, len(root))), output(bytes.Repeat([]byte{0xbb}, len(data)))
	v, err := engine.RestoreVersionedPinnedToScratch(ctx, s, p.ID, p.Version, p.ManifestSHA256, outRoot, outData)
	if err != nil {
		return err
	}
	if v.ManifestSHA256 != p.ManifestSHA256 || !bytes.Equal(outRoot, root) || !bytes.Equal(outData, data) {
		return errors.New("restore_mismatch")
	}
	return nil
}
func runCompressed(mode, path string, crash bool, rep *report) error {
	if crash || mode != "prepare" && mode != "verify" && mode != "negative" && mode != "cleanup" {
		return errors.New("invalid_compressed_mode")
	}
	if err := labGate(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r, err := loadCompressedRecord(ctx, path, mode == "prepare")
	if err != nil {
		return err
	}
	rep.RunID = r.RunID
	rep.Scope = "local_storage_compressed_v2_contract_only"
	rep.Version = 2
	creds, err := credentials()
	if err != nil {
		return err
	}
	prefix := "lab-contract-v2/" + r.RunID
	store, err := snapshotstore.New(snapshotstore.Config{Bucket: bucket, Prefix: prefix, Region: region, Endpoint: endpoint, AllowLoopbackHTTP: true, RequestTimeout: 10 * time.Second}, creds)
	if err != nil {
		return err
	}
	defer store.Close()
	var engine *snapshotpublication.Engine
	client := rawClient(creds)
	allowed := map[string]bool{}
	for _, key := range r.OwnedKeys {
		allowed[key] = true
	}
	planned := plannedCompressedBackend{Backend: store, allowed: allowed}
	engine, _ = snapshotpublication.New(planned)
	rep.OwnedObjectCount = len(allowed)
	// Every mutation below is constrained by the private durable exact key plan.
	if mode == "cleanup" {
		rep.Checks["cleanup_started"] = true
		for _, key := range r.OwnedKeys {
			_, err = client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: aws.String(prefix + "/" + key)})
			if err != nil {
				return err
			}
			if !absence(ctx, store, key) {
				return errors.New("owned_cleanup_not_verified")
			}
		}
		rep.Checks["all_exact_owned_keys_absent"] = true
		return nil
	}
	if mode == "prepare" || mode == "negative" {
		for i, p := range r.Publications {
			if mode == "prepare" && i == 2 || mode == "negative" && i != 2 {
				continue
			}
			_, root, data := compressedFixture(r.RunID, i == 2)
			if p.Version == 1 {
				_, err = engine.Publish(ctx, p.Source, p.ID, bytes.NewReader(root), bytes.NewReader(data))
			} else {
				publisher := engine
				if i == 2 {
					publisher, _ = snapshotpublication.New(lostCompressedReply{planned})
				}
				_, err = publisher.PublishV2(ctx, p.Source, p.ID, r.EncoderProfile, bytes.NewReader(root), bytes.NewReader(data))
			}
			if err != nil {
				return err
			}
			if err = verifyCompressed(ctx, engine, p, r.RunID); err != nil {
				return err
			}
		}
	}
	if mode == "negative" {
		p := r.Publications[2]
		w := &forbiddenCompressedOutput{}
		if _, err = engine.RestoreVersionedPinnedToScratch(ctx, p.Source, p.ID, 2, strings.Repeat("0", 64), w, w); err == nil || w.writes != 0 {
			return errors.New("wrong_pin_wrote_output")
		}
		rep.Checks["wrong_pin_before_writes"] = true
		rep.Checks["injected_success_reply_loss_readback_verified"] = true
		_, root, data := compressedFixture(r.RunID, true)
		var key string
		var stored []byte
		_, err = snapshotexport.ScanV2(ctx, r.EncoderProfile, p.Source, bytes.NewReader(root), bytes.NewReader(data), func(_ context.Context, c snapshotexport.ChunkV2, b []byte) error {
			if c.Extent.Encoding == "gzip" {
				key = "projects/" + p.Source.ProjectID + "/chunks/gzip/" + c.Extent.StoredSHA256
				stored = bytes.Clone(b)
			}
			return nil
		})
		if err != nil {
			return err
		}
		if !allowed[key] || !strings.HasPrefix(key, "projects/lab-contract-v2-negative/") {
			return errors.New("unowned_negative_key")
		}
		corrupt := bytes.Clone(stored)
		corrupt[0] ^= 1
		_, err = client.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(bucket), Key: aws.String(prefix + "/" + key), Body: bytes.NewReader(corrupt), ContentLength: aws.Int64(int64(len(corrupt)))})
		if err != nil {
			return err
		}
		if _, err = engine.VerifyVersioned(ctx, p.Source, p.ID, 2); err == nil {
			return errors.New("corrupt_object_accepted")
		}
		rep.Checks["corrupt_gzip_rejected"] = true
		_, err = client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(bucket), Key: aws.String(prefix + "/" + key)})
		if err != nil {
			return err
		}
		if _, err = engine.VerifyVersioned(ctx, p.Source, p.ID, 2); err == nil {
			return errors.New("missing_object_accepted")
		}
		rep.Checks["missing_gzip_rejected"] = true
		if err = store.PutIfAbsent(ctx, key, bytes.NewReader(stored), int64(len(stored))); err != nil {
			return err
		}
		if err = verifyCompressed(ctx, engine, p, r.RunID); err != nil {
			return err
		}
	}
	for _, p := range r.Publications[:2] {
		if err = verifyCompressed(ctx, engine, p, r.RunID); err != nil {
			return err
		}
	}
	rep.Checks["pinned_v1_v2_exact_pair_restore"] = true
	rep.Checks["mixed_raw_zero_gzip"] = true
	rep.Checks["logical_reservation_basis_unchanged_no_cp_mutation"] = true
	rep.Checks["private_owned_plan_persisted_before_writes"] = true
	return nil
}
