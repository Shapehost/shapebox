package localhelper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGenerationRejectsBodyQueryAndMethod(t *testing.T) {
	for _, v := range []struct{ method, path, body string }{{"POST", "/v1/linux-smoke/generation", ""}, {"GET", "/v1/linux-smoke/generation?x=y", ""}, {"GET", "/v1/linux-smoke/generation", "{}"}} {
		called := false
		r := httptest.NewRequest(v.method, v.path, strings.NewReader(v.body))
		w := httptest.NewRecorder()
		serveGeneration(w, r, func(context.Context) (hostruntime.GenerationObservation, error) {
			called = true
			return hostruntime.GenerationObservation{}, nil
		})
		if w.Code != 400 || called {
			t.Fatal("invalid request observed host")
		}
	}
	w := httptest.NewRecorder()
	serveGeneration(w, httptest.NewRequest("GET", "/v1/linux-smoke/generation", nil), nil)
	if w.Code != 404 {
		t.Fatal(w.Code)
	}
}
func TestGenerationNeverReturnsInvalidObservation(t *testing.T) {
	w := httptest.NewRecorder()
	serveGeneration(w, httptest.NewRequest("GET", "/v1/linux-smoke/generation", nil), func(context.Context) (hostruntime.GenerationObservation, error) {
		return hostruntime.GenerationObservation{Ready: true}, nil
	})
	if w.Code != 503 {
		t.Fatal(w.Code)
	}
}

func TestFleetGenerationCapabilityKeepsQualifiedGeneration(t *testing.T) {
	base := runtimeObservation()
	observe := func(context.Context) (hostruntime.GenerationObservation, error) { return base, nil }
	raw, e := json.Marshal(base)
	if e != nil || strings.Contains(string(raw), "runtime_profiles") {
		t.Fatal("legacy capability must be omitted", string(raw), e)
	}
	wrapped := fleetProfileGeneration(observe)
	g, e := wrapped(context.Background())
	if e != nil || !g.Valid() || g.SHA256 != base.SHA256 || len(g.RuntimeProfiles) != 1 || g.RuntimeProfiles[0] != runtimeprofile.Legacy().SHA256() {
		t.Fatal(g, e)
	}
	before, _ := json.Marshal(base.Generation)
	after, _ := json.Marshal(g.Generation)
	if string(before) != string(after) {
		t.Fatal("capability changed qualification generation")
	}
	// The endpoint uses the same wrapped observer used by runtime authorization.
	w := httptest.NewRecorder()
	serveGeneration(w, httptest.NewRequest("GET", "/v1/linux-smoke/generation", nil), wrapped)
	var got hostruntime.GenerationObservation
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || !got.Valid() || len(got.RuntimeProfiles) != 1 || got.RuntimeProfiles[0] != g.RuntimeProfiles[0] || got.SHA256 != g.SHA256 {
		t.Fatal(w.Code, w.Body.String())
	}
	g.RuntimeProfiles[0] = "changed"
	again, e := wrapped(context.Background())
	if e != nil || again.RuntimeProfiles[0] != runtimeprofile.Legacy().SHA256() {
		t.Fatal("capability aliases caller memory", again, e)
	}
	for _, profiles := range [][]string{{"bad"}, {runtimeprofile.Legacy().SHA256(), runtimeprofile.Legacy().SHA256()}} {
		bad := base
		bad.RuntimeProfiles = profiles
		if bad.Valid() {
			t.Fatal("invalid capability accepted")
		}
	}
}
func TestFleetGenerationCapabilityFailsClosed(t *testing.T) {
	expected := errors.New("generation unavailable")
	for _, failure := range []error{expected, nil} {
		wrapped := fleetProfileGeneration(func(context.Context) (hostruntime.GenerationObservation, error) {
			return hostruntime.GenerationObservation{}, failure
		})
		g, e := wrapped(context.Background())
		if e == nil || len(g.RuntimeProfiles) != 0 {
			t.Fatal("advertised capability without valid generation", g, e)
		}
	}
}

func TestFleetAdvertisesOnlyHashedConfiguredBase(t *testing.T) {
	base := runtimeObservation()
	shape := runtimeprofile.Legacy()
	shape.MemoryMiB = 1024
	base.Generation.RuntimeProfile = &shape
	base.Generation.RuntimeProfileSHA256 = shape.SHA256()
	raw, _ := json.Marshal(base.Generation)
	sum := sha256.Sum256(raw)
	base.SHA256 = hex.EncodeToString(sum[:])
	wrapped := fleetProfileGeneration(func(context.Context) (hostruntime.GenerationObservation, error) { return base, nil })
	got, e := wrapped(context.Background())
	if e != nil || len(got.RuntimeProfiles) != 1 || got.RuntimeProfiles[0] != shape.SHA256() || got.SHA256 != base.SHA256 {
		t.Fatal(got, e)
	}
	base.Generation.RuntimeProfileSHA256 = runtimeprofile.Legacy().SHA256()
	if _, e = wrapped(context.Background()); e == nil {
		t.Fatal("unbound candidate advertised")
	}
}
