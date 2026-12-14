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

// Simulate process loss after a real partial data write, before the
// caller can receive a result or run deferred scratch cleanup.
type exitDuringRestore struct{ *os.File }

func (w exitDuringRestore) WriteAt(b []byte, off int64) (int, error) {
	if off != 0 || len(b) < 2 {
		return 0, io.ErrShortWrite
	}
	n, err := w.File.WriteAt(b[:len(b)/2], off)
	if err == nil {
		os.Exit(74)
	}
	return n, err
}

func (p pairProcess) interruptRestore(t *testing.T, engine *snapshotpublication.Engine) {
	t.Helper()
	create := func(name string) *os.File {
		f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	root, data := create("partial-root"), create("partial-data")
	_, err := engine.RestoreVersionedPinnedToScratch(t.Context(), p.Ref.Source, p.Ref.ID, p.Ref.Version, p.Ref.ManifestSHA256, root, exitDuringRestore{data})
	t.Fatalf("restore returned instead of exiting during data write: %v", err)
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
	if p.Phase == "restore" || p.Phase == "partial" {
		for _, name := range []string{"root", "data"} {
			if _, err := os.Stat(name); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unexpected source")
			}
		}
		if p.Phase == "restore" {
			restoreContractPair(t, p.Prefix, p.Ref, nil)
			return
		}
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
	case "retry", "partial":
	default:
		t.Fatal("unknown phase")
	}
	engine, err := snapshotpublication.New(backend)
	if err != nil {
		t.Fatal(err)
	}
	if p.Phase == "partial" {
		p.interruptRestore(t, engine)
		return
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
				if phase == "exit" || phase == "partial" {
					want := 73
					if phase == "partial" {
						want = 74
					}
					var exit *exec.ExitError
					if !errors.As(err, &exit) || exit.ExitCode() != want {
						t.Fatalf("%s child expected exit %d: %v", phase, want, err)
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
			// The failed attempt leaves a complete root alongside torn data.
			// Retain both as evidence while a new child starts from scratch.
			partial := t.TempDir()
			invoke("partial", partial)
			read := func(name string) []byte {
				t.Helper()
				b, err := os.ReadFile(filepath.Join(partial, name))
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			root, data := read("partial-root"), read("partial-data")
			if int64(len(root)) != ref.Source.Root.Bytes || hash(root) != ref.Source.Root.SHA256 ||
				len(data) == 0 || int64(len(data)) >= ref.Source.Data.Bytes || !bytes.Equal(data, bytes.Repeat([]byte("paired-data"), 8192)[:len(data)]) {
				t.Fatalf("unexpected interrupted pair lengths: root %d data %d", len(root), len(data))
			}
			invoke("restore", t.TempDir())
			if !bytes.Equal(root, read("partial-root")) || !bytes.Equal(data, read("partial-data")) || len(env.list(t, env.root)) != 3 {
				t.Fatal("fresh restore changed interrupted scratch or object count")
			}
		})
	}
}
