//go:build linux

package hostruntime

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

type admissionCrashInput struct {
	Dir, Name, Boundary string
	Value               json.RawMessage
	Profile             *Profile
	Spec                PublicationRestoreSpec
	Limits              FleetLimits
}

const admissionChildEnv = "AGENTS_CLOUD_ADMISSION_TEST_CHILD"

func TestPublicationAdmissionCrashChild(t *testing.T) {
	encoded := os.Getenv(admissionChildEnv)
	if encoded == "" {
		t.Skip("subprocess only")
	}
	raw, e := base64.RawURLEncoding.DecodeString(encoded)
	if e != nil {
		t.Fatal(e)
	}
	var in admissionCrashInput
	if e = json.Unmarshal(raw, &in); e != nil {
		t.Fatal(e)
	}
	hook := func(point string) error {
		if point == in.Boundary {
			os.Stdout.WriteString("admission-boundary\n")
			for {
				time.Sleep(time.Hour)
			}
		}
		return nil
	}
	if in.Profile != nil {
		f, err := NewPersistentFleet(context.Background(), *in.Profile, in.Limits)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		_, e = f.beginPublicationRestore(context.Background(), in.Spec, hook)
	} else {
		e = publicationAtomicWrite(in.Dir, in.Name, in.Value, hook)
	}
	t.Fatalf("returned before boundary: %v", e)
}
func admissionKillAt(t *testing.T, in admissionCrashInput) {
	t.Helper()
	raw, e := json.Marshal(in)
	if e != nil {
		t.Fatal(e)
	}
	command := exec.Command(os.Args[0], "-test.run=^TestPublicationAdmissionCrashChild$", "-test.v")
	command.Env = append(os.Environ(), admissionChildEnv+"="+base64.RawURLEncoding.EncodeToString(raw))
	command.Stderr = os.Stderr
	out, e := command.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = command.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { _ = command.Process.Kill() }()
	reached := make(chan bool, 1)
	go func() {
		scanner := bufio.NewScanner(out)
		for scanner.Scan() {
			if scanner.Text() == "admission-boundary" {
				reached <- true
				return
			}
		}
		reached <- false
	}()
	select {
	case ok := <-reached:
		if !ok {
			_ = command.Wait()
			t.Fatal("child exited before boundary")
		}
	case <-time.After(120 * time.Second):
		_ = command.Process.Kill()
		_ = command.Wait()
		t.Fatal("child boundary timeout")
	}
	if e = command.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	if e = command.Wait(); e == nil {
		t.Fatal("expected killed process")
	}
}
func TestPublicationAdmissionSIGKILLAtomicRecords(t *testing.T) {
	s := publicationTestSpec()
	values := map[string]any{
		s.Restore.OperationID + ".json": fleetEntry{Version: 1, Owner: s.Restore.OperationID, OperationID: s.Restore.OperationID, CommandSHA256: s.Restore.CommandSHA256, RuntimeUID: 710000, RuntimeGID: 720000, ProfileSHA256: profileHash(Profile{}), NetworkMode: "isolated_no_nic", RestoreManifestSHA256: s.Restore.ManifestSHA256},
		"publication-import.json":       PublicationImportStatus{Version: 1, Spec: s, CommandSHA256: s.Restore.CommandSHA256, State: "receiving"},
		"restore.json":                  snapshotRestoreRecord{Spec: s.Restore, Manifest: s.Source.Snapshot},
	}
	for name, value := range values {
		for _, boundary := range []string{"record-synced", "record-linked", "record-durable"} {
			t.Run(name+"/"+boundary, func(t *testing.T) {
				dir := allocationCrashTemp(t)
				raw, e := json.Marshal(value)
				if e != nil {
					t.Fatal(e)
				}
				admissionKillAt(t, admissionCrashInput{Dir: dir, Name: name, Boundary: boundary, Value: raw})
				observed, e := readJournalMode(filepath.Join(dir, name), true)
				if boundary == "record-synced" {
					if !os.IsNotExist(e) {
						t.Fatalf("unlinked record visible: %v", e)
					}
				} else if e != nil || !snapshotEqual(observed, value) {
					t.Fatalf("linked record incomplete: %s %v", observed, e)
				}
				if e = publicationAdmissionWrite(dir, name, value); e != nil {
					t.Fatal(e)
				}
				if e = publicationAdmissionWrite(dir, name, value); e != nil {
					t.Fatal("exact replay", e)
				}
				observed, e = readJournalMode(filepath.Join(dir, name), true)
				if e != nil || !snapshotEqual(observed, value) {
					t.Fatal("recovered record differs", e)
				}
				entries, e := os.ReadDir(dir)
				if e != nil || len(entries) != 1 || entries[0].Name() != name {
					t.Fatal("unexpected named temporary or duplicate", entries, e)
				}
				if e = publicationAdmissionWrite(dir, name, map[string]string{"conflict": "changed"}); !errors.Is(e, ErrProfileConflict) {
					t.Fatal("conflicting replay accepted", e)
				}
			})
		}
	}
}
func TestPublicationAdmissionLegacyPartialRecordsStayHeld(t *testing.T) {
	for _, name := range []string{"11111111111111111111111111111111.json", "publication-import.json", "restore.json"} {
		t.Run(name, func(t *testing.T) {
			dir := allocationCrashTemp(t)
			path := filepath.Join(dir, name)
			partial := []byte(`{"version":`)
			if e := os.WriteFile(path, partial, 0600); e != nil {
				t.Fatal(e)
			}
			if e := publicationAdmissionWrite(dir, name, map[string]int{"version": 1}); e == nil {
				t.Fatal("partial legacy record replaced")
			}
			got, e := os.ReadFile(path)
			if e != nil || string(got) != string(partial) {
				t.Fatal("legacy bytes changed", e)
			}
		})
	}
}
