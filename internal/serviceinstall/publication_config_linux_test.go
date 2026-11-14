//go:build linux

package serviceinstall

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublicationFreshProtectedInputs(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-protected /run fixture required")
	}
	dir, e := os.MkdirTemp("/run", "agents-cloud-publication-install-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	p := publicationPlanFixture(t)
	source := p.Publication.Source
	source.CredentialsFile = filepath.Join(dir, "secret.json")
	raw, _ := json.Marshal(source)
	backend := filepath.Join(dir, "backend.json")
	secret := []byte(`{"access_key_id":"fixture-access","secret_access_key":"fixture-sensitive-value"}`)
	for path, b := range map[string][]byte{backend: raw, source.CredentialsFile: secret} {
		if e = os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	bound, e := buildPublicationPlan(PublicationConfig{BackendFile: backend})
	if e != nil {
		t.Fatal(e)
	}
	// Exercise the actual serialized planner/apply boundary, not just an in-memory value.
	p.Config.Publication = &PublicationConfig{BackendFile: backend}
	p.Publication = bound
	p.NodeUnit, p.HelperUnit = renderUnits(p)
	p.ProposedActions = actions(p)
	p.Digest = planHash(p)
	encoded, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	var applied Plan
	if e = decode(encoded, &applied); e != nil {
		t.Fatal(e)
	}
	if e = ValidatePlan(applied); e != nil {
		t.Fatal(e)
	}
	bound = applied.Publication
	files, e := publicationInputFiles(bound)
	if e != nil || len(files) != 2 || string(files[1].data) != string(secret) {
		t.Fatal("fresh secret resolution failed", e)
	}
	r, e := recordPath(source.CredentialsFile, 0600, files[1].ticket)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(r)
	if r.SHA256 != "" || strings.Contains(string(b), hash(secret)) || strings.Contains(string(b), "fixture-sensitive-value") {
		t.Fatal("credential digest recorded")
	}
	if e = os.Chmod(source.CredentialsFile, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = publicationInputFiles(bound); e == nil {
		t.Fatal("nonprivate credential accepted")
	}
	if e = os.Chmod(source.CredentialsFile, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(backend, []byte(`{}`), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = publicationInputFiles(bound); e == nil {
		t.Fatal("changed backend source accepted")
	}
}
