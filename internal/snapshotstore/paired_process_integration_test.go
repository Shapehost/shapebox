//go:build integration

package snapshotstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

// A successful PUT reached the provider, but the client dies before the
// engine can inspect the response or verify the stored bytes.
type exitOnStoredObject struct{ *Store }

func (s exitOnStoredObject) PutIfAbsent(ctx context.Context, key string, body io.Reader, n int64) error {
	if err := s.Store.PutIfAbsent(ctx, key, body, n); err != nil {
		return err
	}
	os.Exit(73)
	return nil
}

const pairChild = "SHAPEBOX_TEST_PAIR_PROCESS"

type pairProcess struct {
	Prefix string
	Phase  string
	Ref    snapshotpublication.ManifestRef
}

func (p pairProcess) child(t *testing.T) {
	t.Helper()
	if !regexp.MustCompile("^"+regexp.QuoteMeta(contractRetentionRoot)+"[0-9a-f]{16}/$").MatchString(p.Prefix) || os.Getenv(envTLS) != "" {
		t.Fatal("requires a loopback contract prefix")
	}
	if p.Phase == "restore" {
		for _, name := range []string{"root", "data"} {
			if _, err := os.Stat(name); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unexpected source")
			}
		}
		restoreContractPair(t, p.Prefix, p.Ref, nil)
		return
	}
	settings, err := loadContractSettings(os.Getenv, true)
	if err != nil {
		t.Fatal(err)
	}
	store, err := New(settings.storeConfig(settings.bucket, strings.TrimSuffix(p.Prefix, "/")), settings.provider())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var backend snapshotpublication.Backend = store
	switch p.Phase {
	case "exit":
		backend = exitOnStoredObject{store}
	case "retry":
	default:
		t.Fatal("unknown phase")
	}
	engine, err := snapshotpublication.New(backend)
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.Open("root")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	data, err := os.Open("data")
	if err != nil {
		t.Fatal(err)
	}
	defer data.Close()
	var pin string
	switch p.Ref.Version {
	case snapshotexport.Version:
		pub, e := engine.Publish(t.Context(), p.Ref.Source, p.Ref.ID, root, data)
		pin, err = pub.ManifestSHA256, e
	case snapshotexport.VersionV2:
		pub, e := engine.PublishV2(t.Context(), p.Ref.Source, p.Ref.ID, snapshotexport.EncoderProfileV2, root, data)
		pin, err = pub.ManifestSHA256, e
	default:
		t.Fatal("unknown version")
	}
	if err != nil || p.Phase != "retry" || pin == "" || pin != p.Ref.ManifestSHA256 {
		t.Fatal("unexpected publish result", err)
	}
}

func TestContractPairedProcessLoss(t *testing.T) {
	if os.Getenv(envEndpoint) == "" || os.Getenv(envTLS) != "" {
		t.Skip("requires disposable loopback S3")
	}
	if input, ok := os.LookupEnv(pairChild); ok {
		var p pairProcess
		if json.Unmarshal([]byte(input), &p) != nil {
			t.Fatal("invalid fixture")
		}
		p.child(t)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []int{snapshotexport.Version, snapshotexport.VersionV2} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			env := contract(t)
			source := t.TempDir()
			disk := func(name string, b []byte) snapshotexport.DiskSpec {
				t.Helper()
				if err := os.WriteFile(filepath.Join(source, name), b, 0600); err != nil {
					t.Fatal(err)
				}
				return snapshotexport.DiskSpec{Bytes: int64(len(b)), SHA256: hash(b)}
			}
			ref := snapshotpublication.ManifestRef{ID: strings.Repeat("a", 32), Version: version, Source: snapshotexport.SourceSpec{
				ProjectID: "project", SnapshotID: strings.Repeat("1", 32), SourceManifestSHA256: strings.Repeat("2", 64),
				Root: disk("root", append(make([]byte, snapshotexport.ChunkBytes), []byte("root-tail")...)),
				Data: disk("data", bytes.Repeat([]byte("paired-data"), 8192)),
			}}
			invoke := func(phase, dir string) {
				t.Helper()
				b, err := json.Marshal(pairProcess{Prefix: env.root, Phase: phase, Ref: ref})
				if err != nil {
					t.Fatal(err)
				}
				cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestContractPairedProcessLoss$", "-test.v", "-test.timeout=1m")
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), pairChild+"="+string(b))
				result, err := cmd.CombinedOutput()
				if phase == "exit" {
					var exit *exec.ExitError
					if !errors.As(err, &exit) || exit.ExitCode() != 73 {
						t.Fatalf("expected client exit after PUT: %v", err)
					}
				} else if err != nil || !bytes.Contains(result, []byte("--- PASS: TestContractPairedProcessLoss ")) {
					t.Fatalf("%s child did not pass: %v", phase, err)
				}
			}
			engine, err := snapshotpublication.New(env.store)
			if err != nil {
				t.Fatal(err)
			}
			for n := 1; n <= 3; n++ {
				invoke("exit", source)
				keys := env.list(t, env.root)
				if len(keys) != n {
					t.Fatalf("expected %d stored objects, got %d", n, len(keys))
				}
				if n < 3 {
					if _, err := engine.LookupVersioned(t.Context(), ref.Source, ref.ID, version); !errors.Is(err, snapshotpublication.ErrNotFound) {
						t.Fatalf("partial pair became visible: %v", err)
					}
				}
			}
			got, err := engine.VerifyVersioned(t.Context(), ref.Source, ref.ID, version)
			if err != nil || got.ManifestSHA256 == "" {
				t.Fatal("lost manifest reply", err)
			}
			ref.ManifestSHA256 = got.ManifestSHA256
			invoke("retry", source)
			if len(env.list(t, env.root)) != 3 {
				t.Fatal("retry changed object count")
			}
			env.store.Close()
			if err := os.RemoveAll(source); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(source); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("source still exists", err)
			}
			invoke("restore", t.TempDir())
		})
	}
}
