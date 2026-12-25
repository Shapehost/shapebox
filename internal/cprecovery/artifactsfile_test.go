package cprecovery

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/snapshotexport"
)

// TestWorstArtifactReferenceIsMaximal proves the reference the read bound is
// derived from is the longest encoding validation accepts: every identifier is
// at its pattern's maximum, every enumerated value is the longest accepted, and
// no pair of disk sizes has more decimal digits.
func TestWorstArtifactReferenceIsMaximal(t *testing.T) {
	worst := worstArtifactReference(7)
	if err := worst.validate(); err != nil {
		t.Fatalf("worst-case reference rejected: %v", err)
	}
	longer := map[string]func(*ArtifactReference){
		"project":  func(r *ArtifactReference) { r.ProjectID += "p"; r.Source.ProjectID = r.ProjectID },
		"backend":  func(r *ArtifactReference) { r.BackendID += "b" },
		"scope":    func(r *ArtifactReference) { r.BackendScope += "x" },
		"state":    func(r *ArtifactReference) { r.State += "x" },
		"format":   func(r *ArtifactReference) { r.ManifestFormat += "x" },
		"version":  func(r *ArtifactReference) { r.ManifestVersion = 10 },
		"snapshot": func(r *ArtifactReference) { r.SnapshotID += "0"; r.Source.SnapshotID = r.SnapshotID },
		"id":       func(r *ArtifactReference) { r.PublicationID += "0" },
		"digest":   func(r *ArtifactReference) { r.ManifestSHA256 += "0" },
		"config":   func(r *ArtifactReference) { r.BackendConfigSHA256 += "0" },
	}
	for name, grow := range longer {
		r := worstArtifactReference(7)
		grow(&r)
		if r.validate() == nil {
			t.Errorf("%s: a longer value validates, so the derived bound is too small", name)
		}
	}
	// Every other enumerated value that validates is no longer than the worst.
	for _, alt := range []struct{ scope, state, format string }{
		{"local", "verified", "raw-zero-v1"}, {"independent_unqualified", "verified", "raw-zero-gzip-v2"}, {"local", "released", "raw-zero-gzip-v2"},
	} {
		r := worstArtifactReference(7)
		r.BackendScope, r.State, r.ManifestFormat = alt.scope, alt.state, alt.format
		if alt.format == "raw-zero-v1" {
			r.ManifestVersion = snapshotexport.Version
		}
		if r.validate() == nil && len(alt.scope)+len(alt.state)+len(alt.format) > len(worst.BackendScope)+len(worst.State)+len(worst.ManifestFormat) {
			t.Errorf("%v validates and is longer than the worst case", alt)
		}
	}
	digits := func(n int64) int { return len(fmt.Sprint(n)) }
	most := digits(worst.Source.Root.Bytes) + digits(worst.Source.Data.Bytes)
	for a := 1; a <= 19; a++ {
		for b := 1; b <= 19; b++ {
			if a+b <= most {
				continue
			}
			s := worst.Source
			s.Root.Bytes, s.Data.Bytes = int64(math.Pow10(a-1)), int64(math.Pow10(b-1))
			if s.Validate() == nil {
				t.Errorf("disk sizes with %d+%d digits validate; the worst case has %d", a, b, most)
			}
		}
	}
	// The excluded-state map is bounded where backup encodes it.
	set := worstArtifactSet(1)
	if _, err := encodeArtifacts(set); err != nil {
		t.Fatalf("worst-case excluded states refused: %v", err)
	}
	for name, edit := range map[string]func(ArtifactSet){
		"one more state": func(s ArtifactSet) { s.Excluded["extra"] = 1 },
		"longer state":   func(s ArtifactSet) { s.Excluded[strings.Repeat("a", excludedStateChars+1)] = 1 },
		"escaped state":  func(s ArtifactSet) { s.Excluded["<"] = 1 },
		"negative count": func(s ArtifactSet) { s.Excluded["pending"] = -1 },
	} {
		s := worstArtifactSet(1)
		if name == "negative count" || name == "escaped state" || name == "longer state" {
			delete(s.Excluded, fmt.Sprintf("%0*d", excludedStateChars, 0))
		}
		edit(s)
		if _, err := encodeArtifacts(s); err == nil {
			t.Errorf("%s: encodeArtifacts accepted it", name)
		}
	}
	if got := set.Excluded[fmt.Sprintf("%0*d", excludedStateChars, 0)]; got != math.MaxInt {
		t.Errorf("worst excluded count %d, want the largest int", got)
	}
}

func TestArtifactsDocumentBound(t *testing.T) {
	if maxArtifactsDocumentBytes != artifactsDocumentLimit(maxArtifactReferences) {
		t.Fatal("read bound is not derived from the reference bound")
	}
	// Old backups below the old cap keep verifying: the bound only grows.
	if maxArtifactsDocumentBytes <= maxDocumentBytes {
		t.Fatalf("artifacts bound %d is not above the old %d-byte cap", maxArtifactsDocumentBytes, maxDocumentBytes)
	}
	if sealedMemberLimit(artifactsFile) != maxArtifactsDocumentBytes || sealedMemberLimit(inventoryFile) != maxDocumentBytes || sealedMemberLimit(manifestFile) != maxDocumentBytes {
		t.Fatal("sealed member limits differ from the unsealed read bounds")
	}
	t.Logf("artifacts.json bound: %d bytes for %d references", maxArtifactsDocumentBytes, maxArtifactReferences)
}

// TestArtifactsDocumentAtBoundReadsBack builds the worst-case artifacts.json at
// maxArtifactReferences: it is exactly the bound, backup's write path reads it
// back, verify-backup and a seal/unseal round trip accept it. One more
// reference is refused at encode time, before anything is written.
func TestArtifactsDocumentAtBoundReadsBack(t *testing.T) {
	set := worstArtifactSet(maxArtifactReferences)
	raw, err := encodeArtifacts(set)
	if err != nil {
		t.Fatalf("worst case at the reference bound refused: %v", err)
	}
	if int64(len(raw)) != maxArtifactsDocumentBytes {
		t.Fatalf("worst case encodes to %d bytes, bound is %d", len(raw), maxArtifactsDocumentBytes)
	}
	dir := sealedBackup(t, "https://bound.example", KeyIdentity{}, set.References[:1])
	path := filepath.Join(dir, artifactsFile)
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = writeArtifacts(path, raw, set); err != nil {
		t.Fatalf("backup read-back refused the worst case: %v", err)
	}
	raw = nil
	resealManifest(t, dir, ArtifactSummary{References: len(set.References), Excluded: set.Excluded})
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	v, err := VerifyBackup(dir)
	runtime.ReadMemStats(&after)
	if err != nil || len(v.Artifacts.References) != maxArtifactReferences {
		t.Fatalf("verify-backup refused the worst case: %v", err)
	}
	// Recorded for the register (OPS-40): the memory the recovery tool spends.
	t.Logf("worst case at the bound: %d bytes; VerifyBackup allocated %d MiB, live heap after %d MiB", maxArtifactsDocumentBytes, (after.TotalAlloc-before.TotalAlloc)>>20, after.HeapAlloc>>20)
	key := filepath.Join(privateDir(t), "backup.key")
	if err = GenerateWrappingKey(key); err != nil {
		t.Fatal(err)
	}
	if _, _, err = SealBackup(dir, key, v.ManifestSHA256); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenSealed(filepath.Join(dir, sealedFile), key, "", ""); err != nil {
		t.Fatalf("unseal refused the worst case: %v", err)
	}

	over := ArtifactSet{Version: set.Version, References: append(set.References, worstArtifactReference(maxArtifactReferences)), Excluded: set.Excluded}
	_, err = encodeArtifacts(over)
	var tooLarge *DocumentTooLargeError
	if !errors.As(err, &tooLarge) || tooLarge.Limit != maxArtifactsDocumentBytes || tooLarge.Bytes <= maxArtifactsDocumentBytes {
		t.Fatalf("one reference over the bound: %v", err)
	}
	if !strings.Contains(err.Error(), "too large") || strings.Contains(err.Error(), "malformed") {
		t.Fatalf("over-bound error does not say too large: %v", err)
	}
}

// TestArtifactsTooLargeIsNotMalformed: verify-backup, restore (through
// VerifyBackup) and unseal report an artifacts.json past the bound as too
// large, with the size and bound, not as malformed.
func TestArtifactsTooLargeIsNotMalformed(t *testing.T) {
	dir := sealedBackup(t, "https://bound.example", KeyIdentity{}, nil)
	if err := os.Truncate(filepath.Join(dir, artifactsFile), maxArtifactsDocumentBytes+1); err != nil {
		t.Fatal(err)
	}
	resealManifest(t, dir, ArtifactSummary{})
	_, err := VerifyBackup(dir)
	var tooLarge *DocumentTooLargeError
	if !errors.Is(err, ErrRefused) || !errors.As(err, &tooLarge) || tooLarge.Name != artifactsFile || tooLarge.Bytes != maxArtifactsDocumentBytes+1 {
		t.Fatalf("VerifyBackup: %v", err)
	}
	want := fmt.Sprintf("verify_backup: artifacts.json is too large: %d bytes exceeds the %d-byte limit", maxArtifactsDocumentBytes+1, maxArtifactsDocumentBytes)
	if !strings.HasSuffix(err.Error(), want) || errors.Is(err, ErrArtifactsMalformed) {
		t.Fatalf("VerifyBackup error %q, want suffix %q", err, want)
	}

	// SealBackup verifies first, so seal the oversized member by hand.
	key := filepath.Join(privateDir(t), "backup.key")
	if err = GenerateWrappingKey(key); err != nil {
		t.Fatal(err)
	}
	member := func(name string) string {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	sealed := sealMembers(t, key, [][2]string{{manifestFile, member(manifestFile)}, {inventoryFile, member(inventoryFile)}, {artifactsFile, strings.Repeat(" ", int(maxArtifactsDocumentBytes)+1)}})
	_, err = OpenSealed(sealed, key, "", "")
	if !errors.As(err, &tooLarge) || tooLarge.Name != "sealed "+artifactsFile || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("OpenSealed: %v", err)
	}

	// Malformed content stays "malformed".
	bad := sealedBackup(t, "https://bound.example", KeyIdentity{}, nil)
	writeOver(t, filepath.Join(bad, artifactsFile), []byte("{\"version\":1,\"references\":[],\"excluded_by_state\":{},\"extra\":1}\n"))
	resealManifest(t, bad, ArtifactSummary{})
	if _, err = VerifyBackup(bad); !errors.Is(err, ErrArtifactsMalformed) || errors.As(err, &tooLarge) {
		t.Fatalf("malformed artifacts.json: %v", err)
	}
	// The inventory is reported the same way.
	inv := sealedBackup(t, "https://bound.example", KeyIdentity{}, nil)
	if err = os.Truncate(filepath.Join(inv, inventoryFile), maxDocumentBytes+1); err != nil {
		t.Fatal(err)
	}
	resealManifest(t, inv, ArtifactSummary{})
	if _, err = VerifyBackup(inv); !errors.As(err, &tooLarge) || tooLarge.Name != inventoryFile {
		t.Fatalf("oversized inventory.json: %v", err)
	}
}

// TestWriteArtifactsReadsBack: backup's artifacts.json write fails with a typed
// error unless the verify/restore reader returns exactly what was collected.
func TestWriteArtifactsReadsBack(t *testing.T) {
	ref := worstArtifactReference(1)
	good := ArtifactSet{Version: 1, References: []ArtifactReference{ref}, Excluded: map[string]int{"pending": 2}}
	encode := func(s ArtifactSet) []byte {
		raw, err := marshalArtifacts(s)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	path := func() string { return filepath.Join(privateDir(t), artifactsFile) }

	p := path()
	if err := writeArtifacts(p, encode(good), good); err != nil {
		t.Fatalf("good manifest: %v", err)
	}
	if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("artifacts.json not private: %v", err)
	}
	if err := writeArtifacts(p, encode(good), good); err == nil {
		t.Fatal("an existing artifacts.json was replaced")
	}

	dup := ArtifactSet{Version: 1, References: []ArtifactReference{ref, ref}, Excluded: map[string]int{}}
	other := good
	other.Excluded = map[string]int{"pending": 3}
	for name, c := range map[string]struct {
		raw   []byte
		want  ArtifactSet
		cause error
	}{
		"invalid set":    {encode(dup), dup, nil},
		"differs":        {encode(good), other, nil},
		"not json":       {[]byte("{"), good, ErrArtifactsMalformed},
		"unknown fields": {[]byte(`{"version":1,"references":[],"excluded_by_state":{},"x":1}`), good, ErrArtifactsMalformed},
	} {
		err := writeArtifacts(path(), c.raw, c.want)
		var rb *ArtifactsReadbackError
		if !errors.As(err, &rb) || !strings.Contains(err.Error(), "cannot read back") {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if c.cause != nil && !errors.Is(err, c.cause) {
			t.Errorf("%s: cause %v, want %v", name, err, c.cause)
		}
	}
}

// writeOver replaces a protected backup file in place.
func writeOver(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	writeSecret(t, path, data)
}

// resealManifest rewrites manifest.json after a test changed a backup file, so
// VerifyBackup reaches the document readers.
func resealManifest(t *testing.T, dir string, summary ArtifactSummary) {
	t.Helper()
	raw, err := readProtected(filepath.Join(dir, manifestFile), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var m BackupManifest
	if err = strictJSON(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{dumpFile, inventoryFile, artifactsFile} {
		sum, n, err := hashProtected(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		m.Files[name] = FileDigest{sum, n}
	}
	m.Artifacts = summary
	if err = os.Remove(filepath.Join(dir, manifestFile)); err != nil {
		t.Fatal(err)
	}
	if err = createPrivateJSON(filepath.Join(dir, manifestFile), m); err != nil {
		t.Fatal(err)
	}
}
