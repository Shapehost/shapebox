//go:build linux

// Disposable local-lab reconstruction and exact-key cleanup; never production GC.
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
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/publicationconfig"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

type record struct {
	BackendFile string                       `json:"backend_file"`
	Publication machines.SnapshotPublication `json:"publication"`
}

func read(path string, value any) error {
	raw, e := config.ReadSecret(path)
	if e != nil {
		return e
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e = d.Decode(value); e != nil {
		return e
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing input")
	}
	return nil
}

var stage = "identity"

func run() error {
	input := flag.String("record", "", "root-private verification record")
	cleanup := flag.Bool("cleanup", false, "delete only this verified disposable publication's exact keys")
	flag.Parse()
	host, _ := os.Hostname()
	uuid, e := os.ReadFile("/sys/class/dmi/id/product_uuid")
	if e != nil || os.Geteuid() != 0 || host != "agents-cloud-m0-01" || strings.TrimSpace(strings.ToLower(string(uuid))) != "7d884427-4524-4109-a73b-fc847229a72d" {
		return errors.New("wrong lab identity")
	}
	stage = "protected_record"
	var r record
	if e = read(*input, &r); e != nil {
		return e
	}
	p := r.Publication
	var f publicationconfig.File
	if e = read(r.BackendFile, &f); e != nil {
		return e
	}
	d := f.Destination
	if d.Endpoint != "http://127.0.0.1:8333" || d.Bucket != "ac-snapshot-lab" || d.Scope != "local" || !regexp.MustCompile(`^publication-worker/service-split-[0-9a-f]{12}$`).MatchString(d.Prefix) {
		return errors.New("not an isolated lab namespace")
	}
	identity, store, e := publicationconfig.Load(r.BackendFile)
	if e != nil {
		return e
	}
	defer store.Close()
	if e = validate(p, d, identity); e != nil {
		return e
	}
	stage = "scratch"
	parent := "/var/lib/shapebox"
	var fs syscall.Statfs_t
	if e = syscall.Statfs(parent, &fs); e != nil {
		return e
	}
	if fs.Type != 0x58465342 || fs.Bavail*uint64(fs.Bsize) < uint64(p.Source.Root.Bytes+p.Source.Data.Bytes)+(256<<20) {
		return errors.New("scratch requires available lab XFS")
	}
	dir, e := os.MkdirTemp(parent, "publication-verify-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	root, e := os.OpenFile(filepath.Join(dir, "root.raw"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer root.Close()
	data, e := os.OpenFile(filepath.Join(dir, "data.raw"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer data.Close()
	if e = root.Truncate(p.Source.Root.Bytes); e != nil {
		return e
	}
	if e = data.Truncate(p.Source.Data.Bytes); e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	engine, e := snapshotpublication.New(store)
	if e != nil {
		return e
	}
	stage = "reconstruct"
	verified, e := engine.RestoreToScratch(ctx, p.Source, p.ID, root, data)
	if e != nil {
		return e
	}
	stage = "disk_hashes"
	for _, disk := range []struct {
		file *os.File
		hash string
		size int64
	}{{root, p.Source.Root.SHA256, p.Source.Root.Bytes}, {data, p.Source.Data.SHA256, p.Source.Data.Bytes}} {
		if e = disk.file.Sync(); e != nil {
			return e
		}
		if _, e = disk.file.Seek(0, 0); e != nil {
			return e
		}
		h := sha256.New()
		n, err := io.Copy(h, disk.file)
		if err != nil {
			return err
		}
		if n != disk.size || hex.EncodeToString(h.Sum(nil)) != disk.hash {
			return errors.New("scratch disk hash mismatch")
		}
	}
	deleted := 0
	if *cleanup {
		stage = "exact_key_cleanup"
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
		api := s3.New(s3.Options{Region: d.Region, Credentials: credentials, BaseEndpoint: aws.String(d.Endpoint), UsePathStyle: true, HTTPClient: client, RetryMaxAttempts: 1})
		keys := map[string]bool{}
		for _, extent := range verified.Manifest.Root.Extents {
			if extent.Encoding == "raw" {
				keys["projects/"+p.ProjectID+"/chunks/raw/"+extent.SHA256] = true
			}
		}
		for _, extent := range verified.Manifest.Data.Extents {
			if extent.Encoding == "raw" {
				keys["projects/"+p.ProjectID+"/chunks/raw/"+extent.SHA256] = true
			}
		}
		ordered := []string{"projects/" + p.ProjectID + "/publications/" + p.ID + "/manifest-v1.json"}
		chunks := make([]string, 0, len(keys))
		for key := range keys {
			chunks = append(chunks, key)
		}
		sort.Strings(chunks)
		ordered = append(ordered, chunks...)
		for _, key := range ordered {
			if _, e = api.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(d.Bucket), Key: aws.String(d.Prefix + "/" + key)}); e != nil {
				return errors.New("exact-key cleanup failed")
			}
			body, err := store.Open(ctx, key)
			if body != nil {
				body.Close()
			}
			if !errors.Is(err, snapshotpublication.ErrNotFound) {
				return errors.New("deleted object remains readable")
			}
			deleted++
		}
	}
	if e = root.Close(); e != nil {
		return e
	}
	if e = data.Close(); e != nil {
		return e
	}
	if e = os.RemoveAll(dir); e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"completed": true, "publication_id": p.ID, "manifest_sha256": verified.ManifestSHA256, "full_disk_hashes_verified": true, "scratch_removed": true, "off_host": false, "boot_tested": false, "exact_objects_deleted": deleted, "cleanup_completed": *cleanup})
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "lab publication verification failed at stage", stage)
		os.Exit(1)
	}
}

func validate(p machines.SnapshotPublication, d publicationconfig.Destination, identity machines.PublicationBackend) error {
	// The store reopens the backend after the lab namespace check. Both
	// reconstruction and optional cleanup must target the checked destination.
	bound, err := d.Identity()
	if err != nil || bound != identity {
		return errors.New("publication destination changed")
	}
	if p.State != "released" || p.Backend.ID != identity.ID || p.Backend.ConfigSHA256 != identity.ConfigSHA256 || p.Backend.Scope != identity.Scope || p.Source.Validate() != nil || p.Source.Root.Bytes+p.Source.Data.Bytes > 3<<30 || p.SourceManifestSHA256 != p.Source.SourceManifestSHA256 || p.ProjectID != p.Source.ProjectID || p.SnapshotID != p.Source.SnapshotID {
		return errors.New("invalid released publication binding")
	}
	return nil
}
