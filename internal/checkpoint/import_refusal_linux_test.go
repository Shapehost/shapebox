//go:build linux

package checkpoint

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Version 5 is reserved for offline import experiments. Even if the
// checkpoint artifacts and source compatibility match, ordinary ownership
// operations must leave that version untouched until import is supported.
func TestOrdinaryStoreRefusesReservedImportOwnership(t *testing.T) {
	s, root, m := publishedSourceExited(t)
	ctx, id, pin := t.Context(), m.CheckpointID, m.SHA256()
	name := filepath.Join(root, id+".ownership.json")
	original, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	prior, err := s.Ownership(ctx, id, pin)
	if err != nil {
		t.Fatal(err)
	}
	prior.Version = 5
	imported := Ownership{Version: 5, Revision: 1, CheckpointID: id, ManifestSHA256: pin, Phase: "imported"}
	for _, o := range []Ownership{imported, prior} {
		t.Run(o.Phase, func(t *testing.T) {
			raw, err := json.Marshal(o)
			if err != nil {
				t.Fatal(err)
			}
			raw = append(raw, '\n')
			if err = os.WriteFile(name, raw, 0600); err != nil {
				t.Fatal(err)
			}
			check := func(action string, err error) {
				t.Helper()
				if !errors.Is(err, ErrRecoveryRequired) {
					t.Fatalf("%s: %v", action, err)
				}
				got, readErr := os.ReadFile(name)
				if readErr != nil || !bytes.Equal(got, raw) {
					t.Fatalf("%s changed reserved ownership: %v", action, readErr)
				}
			}
			_, err = s.Ownership(ctx, id, pin)
			check("read", err)
			_, err = s.RecordSourceExit(ctx, id, pin, sourceProof(m))
			check("source exit", err)
			_, fresh, err := s.ClaimResume(ctx, id, pin, resumeIdentity(m), m.Compatibility)
			if fresh {
				t.Fatal("created a claim")
			}
			check("claim", err)
			_, err = s.Retire(ctx, id, pin)
			check("retire", err)
		})
	}
	if err = os.WriteFile(name, original, 0600); err != nil {
		t.Fatal(err)
	}
	if _, fresh, err := s.ClaimResume(ctx, id, pin, resumeIdentity(m), m.Compatibility); err != nil || !fresh {
		t.Fatalf("ordinary control claim: fresh=%v err=%v", fresh, err)
	}
}
