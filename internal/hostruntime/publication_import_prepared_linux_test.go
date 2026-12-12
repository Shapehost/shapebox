//go:build linux

package hostruntime

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const preparedChildEnv = "SHAPEBOX_PREPARED_TEST_CHILD"

type preparedCrashInput struct {
	Base, Owner      Profile
	Spec             PublicationRestoreSpec
	Record, Boundary string
}

func preparedReopen(in preparedCrashInput) *PersistentFleet {
	return &PersistentFleet{ctx: context.Background(), p: in.Base, dir: filepath.Join(in.Base.Workspace, "fleet"), limits: FleetLimits{UIDBase: in.Owner.UID, GIDBase: in.Owner.GID}, managers: map[string]*PersistentManager{in.Spec.Restore.OperationID: {p: in.Owner}}}
}
func TestPublicationPreparedCrashChild(t *testing.T) {
	encoded := os.Getenv(preparedChildEnv)
	if encoded == "" {
		t.Skip("subprocess only")
	}
	raw, e := base64.RawURLEncoding.DecodeString(encoded)
	if e != nil {
		t.Fatal(e)
	}
	var in preparedCrashInput
	if e = json.Unmarshal(raw, &in); e != nil {
		t.Fatal(e)
	}
	f := preparedReopen(in)
	_, e = f.sealPublicationRestore(context.Background(), in.Spec, func(dir *os.File, name string, v any) error {
		return publicationAtomicWriteAt(dir, name, v, func(point string) error {
			if name == in.Record && point == in.Boundary {
				os.Stdout.WriteString("prepared-boundary\n")
				for {
					time.Sleep(time.Hour)
				}
			}
			return nil
		})
	})
	t.Fatalf("seal returned before boundary: %v", e)
}
func preparedKill(t *testing.T, in preparedCrashInput) {
	t.Helper()
	raw, e := json.Marshal(in)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPublicationPreparedCrashChild$", "-test.v")
	c.Env = append(os.Environ(), preparedChildEnv+"="+base64.RawURLEncoding.EncodeToString(raw))
	var stderr bytes.Buffer
	c.Stderr = &stderr
	out, e := c.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = c.Start(); e != nil {
		t.Fatal(e)
	}
	defer c.Process.Kill()
	scan := bufio.NewScanner(out)
	found := false
	for scan.Scan() {
		if scan.Text() == "prepared-boundary" {
			found = true
			break
		}
	}
	if !found {
		_ = c.Wait()
		t.Fatalf("seal boundary not reached: %s", stderr.String())
	}
	if e = c.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	if e = c.Wait(); e == nil {
		t.Fatal("child was not killed")
	}
}
func preparedFixture(t *testing.T) (*PersistentFleet, *PersistentManager, PublicationRestoreSpec, []byte, []byte) {
	t.Helper()
	f, m, s, a, b := allocationCrashFixture(t)
	if e := allocatePublicationPair(context.Background(), m.p, s); e != nil {
		t.Fatal(e)
	}
	if e := f.WritePublicationRestoreChunk(context.Background(), s, "root", 0, a); e != nil {
		t.Fatal(e)
	}
	if e := f.WritePublicationRestoreChunk(context.Background(), s, "data", 0, b); e != nil {
		t.Fatal(e)
	}
	return f, m, s, a, b
}
func TestPublicationPreparedSealSIGKILLRecovery(t *testing.T) {
	for _, record := range []string{"restore-prepared.json", "publication-import-prepared.json"} {
		for _, boundary := range []string{"record-synced", "record-linked", "record-durable"} {
			for _, action := range []string{"resume", "abort"} {
				t.Run(record+"/"+boundary+"/"+action, func(t *testing.T) {
					f, m, s, a, _ := preparedFixture(t)
					in := preparedCrashInput{Base: f.p, Owner: m.p, Spec: s, Record: record, Boundary: boundary}
					preparedKill(t, in)
					reopened := preparedReopen(in)
					ctx := context.Background()
					status, found, e := reopened.LookupPublicationRestore(ctx, s)
					if e != nil || !found || !status.ValidFor(s) {
						t.Fatal(status, found, e)
					}
					firstUnlinked := record == "restore-prepared.json" && boundary == "record-synced"
					if record == "restore-prepared.json" || boundary == "record-synced" {
						if _, err := os.Stat(filepath.Join(m.p.Workspace, "publication-import-prepared.json")); !os.IsNotExist(err) {
							t.Fatal("redundant receipt unexpectedly present", err)
						}
					}
					want := "prepared"
					if firstUnlinked {
						want = "receiving"
					}
					if status.State != want {
						t.Fatal("wrong durable receipt state", status.State, want)
					}
					if !firstUnlinked {
						if e = reopened.WritePublicationRestoreChunk(ctx, s, "root", 0, a); e == nil {
							t.Fatal("prepared receipt reopened writes")
						}
					}
					if action == "resume" {
						result, e := reopened.SealPublicationRestore(ctx, s)
						if e != nil || !result.ValidFor(s) || result.State != "prepared" {
							t.Fatal(result, e)
						}
						again, e := reopened.SealPublicationRestore(ctx, s)
						if e != nil || snapshotHash(again) != snapshotHash(result) {
							t.Fatal("seal replay changed", again, e)
						}
						if e = sealPublicationPairOf(ctx, m.p, s); e != nil {
							t.Fatal("prepared bytes differ", e)
						}
					} else {
						abort := importTestAbort(s)
						receipt, e := reopened.AbortPublicationRestore(ctx, abort)
						if e != nil || !receipt.ValidFor(abort) {
							t.Fatal(receipt, e)
						}
						if e = publicationImportPairAbsent(m.p, s); e != nil {
							t.Fatal(e)
						}
						if _, e = reopened.SealPublicationRestore(ctx, s); e == nil {
							t.Fatal("aborted seal reopened")
						}
					}
				})
			}
		}
	}
}
func TestPublicationPreparedSealRequiresFullPairBeforePublishing(t *testing.T) {
	f, m, s, a, _ := preparedFixture(t)
	a[0] ^= 1
	if e := f.WritePublicationRestoreChunk(context.Background(), s, "root", 0, a); e != nil {
		t.Fatal(e)
	}
	published := false
	_, e := f.sealPublicationRestore(context.Background(), s, func(*os.File, string, any) error { published = true; return nil })
	if e == nil || published {
		t.Fatal("corrupt bytes reached receipt publication", e)
	}
	for _, name := range []string{"restore-prepared.json", "publication-import-prepared.json"} {
		if _, e := os.Stat(filepath.Join(m.p.Workspace, name)); !os.IsNotExist(e) {
			t.Fatal("invalid pair published", name, e)
		}
	}
}
func TestPublicationPreparedLegacyPartialReceiptStaysHeld(t *testing.T) {
	for _, name := range []string{"restore-prepared.json", "publication-import-prepared.json"} {
		t.Run(name, func(t *testing.T) {
			f, m, s, a, _ := preparedFixture(t)
			if name == "publication-import-prepared.json" {
				if e := snapshotWrite(m.p.Workspace, "restore-prepared.json", snapshotRestoreRecord{Spec: s.Restore, Manifest: s.Source.Snapshot}); e != nil {
					t.Fatal(e)
				}
			}
			path := filepath.Join(m.p.Workspace, name)
			partial := []byte(`{"version":`)
			if e := os.WriteFile(path, partial, 0600); e != nil {
				t.Fatal(e)
			}
			if _, e := f.SealPublicationRestore(context.Background(), s); e == nil {
				t.Fatal("legacy partial receipt adopted")
			}
			if e := f.WritePublicationRestoreChunk(context.Background(), s, "root", 0, a); e == nil {
				t.Fatal("legacy partial receipt allowed write")
			}
			if _, e := f.AbortPublicationRestore(context.Background(), importTestAbort(s)); e == nil {
				t.Fatal("legacy partial receipt released")
			}
			got, e := os.ReadFile(path)
			if e != nil || !bytes.Equal(got, partial) {
				t.Fatal("partial receipt changed", e)
			}
			if _, e = os.Stat(importDiskPath(m.p, s, "root.ext4")); e != nil {
				t.Fatal("held root removed", e)
			}
			if _, e = os.Stat(importDiskPath(m.p, s, "data.ext4")); e != nil {
				t.Fatal("held data removed", e)
			}
		})
	}
}
