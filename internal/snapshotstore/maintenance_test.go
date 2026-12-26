package snapshotstore

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/snapshotexport"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

type multipartUpload struct {
	key, id   string
	initiated time.Time
}
type maintenanceFixture struct {
	mu       sync.Mutex
	objects  map[string][]byte
	uploads  []multipartUpload
	aborted  []string
	abort404 string
	deleted  []string
	pageSize int
	failList bool
	hugeList bool
	// listForeign makes object listing return a key outside the requested
	// prefix, as a misbehaving provider might.
	listForeign bool
	// minioUploads models MinIO RELEASE.2025-09-07 ListMultipartUploads
	// (probed on the lab, SNP-55): a non-empty prefix is one exact object
	// name; an empty prefix returns every upload in one untruncated response
	// ordered by initiation time, ignoring key-marker and max-uploads.
	minioUploads bool
	uploadLists  []string // "prefix|key-marker" of each multipart listing
	// emptyTruncatedPrefixed is how many empty, truncated pages a prefixed
	// multipart listing returns before its real answer (AWS permits an empty
	// page with IsTruncated=true).
	emptyTruncatedPrefixed int
	// urlEncodedKeys answers with EncodingType=url and query-escaped keys
	// although the client never asked for it.
	urlEncodedKeys bool
	// prefixIgnored lists nothing for a non-empty prefix but pages an
	// unprefixed listing in key order from key-marker (a hypothetical
	// provider with broken prefix matching).
	prefixIgnored bool
	// Return a truncated fallback page whose continuation precedes the installation.
	earlierFallbackMarker bool
}

func (f *maintenanceFixture) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	const bucket = "/snapshot-test/"
	switch {
	case r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2":
		if f.failList {
			errorXML(w, 503, "SlowDown")
			return
		}
		if f.hugeList {
			w.Header().Set("Content-Type", "application/xml")
			w.Write(bytes.Repeat([]byte(" "), maxListingResponseLen+10))
			return
		}
		q := r.URL.Query()
		prefix, after := q.Get("prefix"), q.Get("start-after")
		limit := f.pageSize
		if n, e := fmt.Sscan(q.Get("max-keys"), &limit); n != 1 || e != nil || limit > f.pageSize {
			limit = f.pageSize
		}
		var keys []string
		for key := range f.objects {
			if strings.HasPrefix(key, prefix) && key > after {
				keys = append(keys, key)
			}
		}
		sort.Strings(keys)
		truncated := len(keys) > limit
		if truncated {
			keys = keys[:limit]
		}
		if f.listForeign {
			keys = append(keys, "lab/other/"+strings.Repeat("z", 8))
		}
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprintf(w, `<ListBucketResult><Name>snapshot-test</Name><IsTruncated>%t</IsTruncated><KeyCount>%d</KeyCount>`, truncated, len(keys))
		for _, key := range keys {
			fmt.Fprintf(w, `<Contents><Key>%s</Key><Size>1</Size></Contents>`, key)
		}
		fmt.Fprint(w, `</ListBucketResult>`)
	case r.Method == http.MethodGet && r.URL.Query().Has("uploads"):
		if f.failList {
			errorXML(w, 503, "SlowDown")
			return
		}
		if f.hugeList {
			w.Header().Set("Content-Type", "application/xml")
			w.Write(bytes.Repeat([]byte(" "), maxListingResponseLen+10))
			return
		}
		prefix, marker := r.URL.Query().Get("prefix"), r.URL.Query().Get("key-marker")
		f.uploadLists = append(f.uploadLists, prefix+"|"+marker)
		if prefix != "" && f.emptyTruncatedPrefixed > 0 {
			f.emptyTruncatedPrefixed--
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprintf(w, `<ListMultipartUploadsResult><Bucket>snapshot-test</Bucket><IsTruncated>true</IsTruncated><NextKeyMarker>%s%04d</NextKeyMarker><NextUploadIdMarker>e</NextUploadIdMarker></ListMultipartUploadsResult>`, prefix, len(f.uploadLists))
			return
		}
		if f.prefixIgnored && prefix != "" {
			prefix = "\x00none"
		}
		var page []multipartUpload
		truncated := false
		sorted := append([]multipartUpload(nil), f.uploads...)
		sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].key < sorted[j].key })
		if f.minioUploads {
			sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].initiated.Before(sorted[j].initiated) })
		}
		for _, u := range sorted {
			if f.minioUploads {
				if prefix == "" || u.key == prefix {
					page = append(page, u)
				}
				continue
			}
			if !strings.HasPrefix(u.key, prefix) || (marker != "" && u.key <= marker) {
				continue
			}
			if len(page) == f.pageSize {
				truncated = true
				break
			}
			page = append(page, u)
		}
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprintf(w, `<ListMultipartUploadsResult><Bucket>snapshot-test</Bucket><IsTruncated>%t</IsTruncated>`, truncated)
		if f.urlEncodedKeys {
			fmt.Fprint(w, `<EncodingType>url</EncodingType>`)
		}
		if truncated && prefix == "" && f.earlierFallbackMarker {
			fmt.Fprint(w, `<NextKeyMarker>earlier/key</NextKeyMarker><NextUploadIdMarker>other</NextUploadIdMarker>`)
		} else if truncated {
			fmt.Fprintf(w, `<NextKeyMarker>%s</NextKeyMarker><NextUploadIdMarker>%s</NextUploadIdMarker>`, page[len(page)-1].key, page[len(page)-1].id)
		}
		for _, u := range page {
			k := u.key
			if f.urlEncodedKeys {
				k = url.QueryEscape(k)
			}
			var escaped strings.Builder
			xml.EscapeText(&escaped, []byte(k))
			fmt.Fprintf(w, `<Upload><Key>%s</Key><UploadId>%s</UploadId><Initiated>%s</Initiated></Upload>`, escaped.String(), u.id, u.initiated.UTC().Format(time.RFC3339))
		}
		fmt.Fprint(w, `</ListMultipartUploadsResult>`)
	case r.Method == http.MethodDelete && r.URL.Query().Has("uploadId"):
		if f.abort404 != "" {
			errorXML(w, 404, f.abort404)
			return
		}
		key := strings.TrimPrefix(r.URL.Path, bucket)
		for i, u := range f.uploads {
			if u.key == key && u.id == r.URL.Query().Get("uploadId") {
				f.uploads = append(f.uploads[:i], f.uploads[i+1:]...)
				f.aborted = append(f.aborted, key)
				w.WriteHeader(204)
				return
			}
		}
		errorXML(w, 404, "NoSuchUpload")
	case r.Method == http.MethodDelete:
		key := strings.TrimPrefix(r.URL.Path, bucket)
		delete(f.objects, key)
		f.deleted = append(f.deleted, key)
		w.WriteHeader(204)
	case r.Method == http.MethodGet:
		raw, ok := f.objects[strings.TrimPrefix(r.URL.Path, bucket)]
		if !ok {
			errorXML(w, 404, "NoSuchKey")
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(raw)))
		w.Write(raw)
	default:
		errorXML(w, 405, "MethodNotAllowed")
	}
}
func newMaintenanceFixture(t *testing.T) (*Store, *maintenanceFixture) {
	t.Helper()
	f := &maintenanceFixture{objects: map[string][]byte{}, pageSize: 1000}
	server := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(server.Close)
	s, e := New(config(server.URL), credentials())
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Close)
	return s, f
}

func TestDeleteExactOwnedKeyIdempotent(t *testing.T) {
	s, f := newMaintenanceFixture(t)
	chunk := key([]byte("x"))
	f.objects["lab/snapshots/"+chunk] = []byte("x")
	for i := 0; i < 2; i++ {
		if e := s.Delete(context.Background(), chunk); e != nil {
			t.Fatal(e)
		}
	}
	if _, ok := f.objects["lab/snapshots/"+chunk]; ok || len(f.deleted) != 2 || f.deleted[0] != "lab/snapshots/"+chunk {
		t.Fatalf("delete %v", f.deleted)
	}
	if _, e := s.Open(context.Background(), chunk); !errors.Is(e, snapshotpublication.ErrNotFound) {
		t.Fatal(e)
	}
	for _, bad := range []string{"", "projects/p/chunks/raw/short", "projects/p/", "../projects/p/chunks/raw/" + strings.Repeat("a", 64), "projects/p/publications/" + strings.Repeat("a", 32) + "/other.json"} {
		if e := s.Delete(context.Background(), bad); !errors.Is(e, ErrInvalid) {
			t.Fatalf("%q reached delete: %v", bad, e)
		}
	}
	if len(f.deleted) != 2 {
		t.Fatal("invalid key reached provider")
	}
}

func TestListProjectPrefixBoundedAndOrdered(t *testing.T) {
	s, f := newMaintenanceFixture(t)
	f.pageSize = 2
	chunks := []string{"projects/p/chunks/raw/" + strings.Repeat("a", 64), "projects/p/chunks/raw/" + strings.Repeat("b", 64), "projects/p/chunks/gzip/" + strings.Repeat("c", 64)}
	for _, k := range chunks {
		f.objects["lab/snapshots/"+k] = []byte("x")
	}
	// Neither another project nor another installation prefix is listed.
	f.objects["lab/snapshots/projects/p2/chunks/raw/"+strings.Repeat("d", 64)] = []byte("x")
	f.objects["lab/other/projects/p/chunks/raw/"+strings.Repeat("e", 64)] = []byte("x")
	var got []string
	after := ""
	for i := 0; ; i++ {
		keys, more, e := s.List(context.Background(), "projects/p/chunks/", after, 2)
		if e != nil {
			t.Fatal(e)
		}
		got = append(got, keys...)
		if !more {
			break
		}
		after = keys[len(keys)-1]
		if i > 3 {
			t.Fatal("listing did not advance")
		}
	}
	want := append([]string(nil), chunks...)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("listed %v want %v", got, want)
	}
	for _, bad := range []struct {
		prefix, after string
		limit         int
	}{{"", "", 1}, {"projects/", "", 1}, {"projects/p/chunks", "", 1}, {"projects/p/other/", "", 1}, {"projects/p/chunks/", "projects/q/chunks/x", 1}, {"projects/p/chunks/", "", 0}, {"projects/p/chunks/", "", 1001}, {"../projects/p/chunks/", "", 1}} {
		if _, _, e := s.List(context.Background(), bad.prefix, bad.after, bad.limit); !errors.Is(e, ErrInvalid) {
			t.Fatalf("%+v reached listing: %v", bad, e)
		}
	}
	f.listForeign = true
	if _, _, e := s.List(context.Background(), "projects/p/chunks/", "", 10); !errors.Is(e, ErrUnavailable) {
		t.Fatal("foreign listed key accepted", e)
	}
	f.listForeign, f.hugeList = false, true
	if _, _, e := s.List(context.Background(), "projects/p/chunks/", "", 10); e == nil {
		t.Fatal("oversized listing accepted")
	}
	f.hugeList, f.failList = false, true
	if _, _, e := s.List(context.Background(), "projects/p/chunks/", "", 10); !errors.Is(e, ErrUnavailable) {
		t.Fatal("listing failure not unavailable", e)
	}
}

func TestAbortStaleMultipartOnlyOwnedOldUploads(t *testing.T) {
	s, f := newMaintenanceFixture(t)
	old, recent := time.Now().Add(-48*time.Hour), time.Now().Add(-time.Minute)
	chunk := "lab/snapshots/projects/p/chunks/raw/" + strings.Repeat("a", 64)
	manifest := "lab/snapshots/projects/p/publications/" + strings.Repeat("b", 32) + "/manifest-v1.json"
	f.uploads = []multipartUpload{
		{chunk, "u1", old},
		{manifest, "u2", old},
		{"lab/snapshots/projects/p/chunks/raw/" + strings.Repeat("c", 64), "u3", recent},
		{"lab/snapshots/projects/p/other/file", "u4", old},        // owned prefix, foreign shape
		{"lab/snapshots-other/projects/p/x", "u5", old},           // sibling prefix
		{"other-installation/projects/p/chunks/raw/x", "u6", old}, // foreign installation
	}
	f.pageSize = 1
	report, e := s.AbortStaleMultipartUploads(context.Background(), 24*time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	if report.Aborted != 2 || report.SkippedRecent != 1 || report.SkippedForeign != 1 || report.Listed != 4 || report.Truncated || report.Unprefixed || report.SkippedOutside != 0 {
		t.Fatalf("%+v", report)
	}
	// A prefix listing that found uploads is not followed by the unprefixed one.
	for _, l := range f.uploadLists {
		if !strings.HasPrefix(l, "lab/snapshots/|") {
			t.Fatalf("unexpected listing %q of %v", l, f.uploadLists)
		}
	}
	if len(f.aborted) != 2 || f.aborted[0] != chunk || f.aborted[1] != manifest || len(f.uploads) != 4 {
		t.Fatalf("aborted %v remaining %v", f.aborted, f.uploads)
	}
	if _, e = s.AbortStaleMultipartUploads(context.Background(), time.Minute); !errors.Is(e, ErrInvalid) {
		t.Fatal("too-short minimum age accepted")
	}
	f.failList = true
	if _, e = s.AbortStaleMultipartUploads(context.Background(), 24*time.Hour); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	f.failList, f.hugeList = false, true
	if _, e = s.AbortStaleMultipartUploads(context.Background(), 24*time.Hour); !errors.Is(e, ErrUnavailable) {
		t.Fatalf("unbounded listing accepted: %v", e)
	}
}

func TestAbortStaleMultipartPageBound(t *testing.T) {
	s, f := newMaintenanceFixture(t)
	f.pageSize = 1
	for i := 0; i < maxMultipartPages+2; i++ {
		f.uploads = append(f.uploads, multipartUpload{fmt.Sprintf("lab/snapshots/projects/p/chunks/raw/%064x", i), fmt.Sprint("u", i), time.Now().Add(-recentBoundary())})
	}
	report, e := s.AbortStaleMultipartUploads(context.Background(), 24*time.Hour)
	if e != nil || !report.Truncated || report.Aborted != 0 || report.SkippedRecent != maxMultipartPages {
		t.Fatalf("%+v %v", report, e)
	}
	// A prefixed page larger than requested is a misbehaving provider:
	// nothing on it is aborted.
	f.uploads, f.pageSize = nil, maxMultipartPerPage+1
	for i := 0; i < maxMultipartPerPage+1; i++ {
		f.uploads = append(f.uploads, multipartUpload{fmt.Sprintf("lab/snapshots/projects/p/chunks/raw/%064x", i), fmt.Sprint("u", i), time.Now().Add(-48 * time.Hour)})
	}
	if report, e = s.AbortStaleMultipartUploads(context.Background(), 24*time.Hour); !errors.Is(e, ErrUnavailable) || report.Aborted != 0 || len(f.aborted) != 0 {
		t.Fatalf("oversized prefixed page accepted: %+v %v", report, e)
	}
}
func recentBoundary() time.Duration { return time.Hour }

// similarPrefixUploads are old uploads with publication-shaped relative keys
// under prefixes that share text with this store's "lab/snapshots/": none is
// ever owned (install-abc vs install-abcd).
func similarPrefixUploads(old time.Time) []multipartUpload {
	rel := "projects/p/chunks/raw/" + strings.Repeat("a", 64)
	return []multipartUpload{
		{"lab/snapshotsd/" + rel, "f1", old},
		{"lab/snapshots" + rel, "f2", old}, // prefix without its slash
		{"lab/snapshots-other/" + rel, "f3", old},
		{"lab/" + rel, "f4", old},
		{"other-installation/lab/snapshots/" + rel, "f5", old},
		{rel, "f6", old},
	}
}

func uploadsLeft(f *maintenanceFixture) map[string]bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	left := map[string]bool{}
	for _, u := range f.uploads {
		left[u.id] = true
	}
	return left
}

// SNP-55: MinIO lists nothing for the installation prefix, so the sweep falls
// back to one unprefixed listing and still aborts only owned stale uploads.
func TestAbortStaleMultipartMinIOFallbackOwnedOnly(t *testing.T) {
	s, f := newMaintenanceFixture(t)
	f.minioUploads = true
	old, recent := time.Now().Add(-48*time.Hour), time.Now().Add(-time.Minute)
	f.uploads = append(similarPrefixUploads(old),
		multipartUpload{"lab/snapshots/projects/p/chunks/raw/" + strings.Repeat("a", 64), "own-old", old.Add(time.Minute)},
		multipartUpload{"lab/snapshots/projects/p/publications/" + strings.Repeat("b", 32) + "/manifest-v1.json", "own-old-manifest", old.Add(2 * time.Minute)},
		multipartUpload{"lab/snapshots/projects/p/chunks/raw/" + strings.Repeat("c", 64), "own-recent", recent},
		multipartUpload{"lab/snapshots/projects/p/scratch/file", "own-prefix-foreign-shape", old},
	)
	report, e := s.AbortStaleMultipartUploads(context.Background(), 24*time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	if !report.Unprefixed || report.Aborted != 2 || report.Listed != 4 || report.SkippedRecent != 1 || report.SkippedForeign != 1 || report.SkippedOutside != 6 || report.Truncated {
		t.Fatalf("%+v", report)
	}
	left := uploadsLeft(f)
	if left["own-old"] || left["own-old-manifest"] || !left["own-recent"] || !left["own-prefix-foreign-shape"] || len(left) != 8 {
		t.Fatalf("remaining %v", left)
	}
	if len(f.uploadLists) != 2 || f.uploadLists[0] != "lab/snapshots/|" || f.uploadLists[1] != "|lab/snapshots/" {
		t.Fatalf("listings %v", f.uploadLists)
	}
}

// The unprefixed fallback on a provider that ignores max-uploads inspects at
// most maxMultipartInspected uploads and reports the rest as remaining work.
func TestAbortStaleMultipartFallbackInspectionBound(t *testing.T) {
	s, f := newMaintenanceFixture(t)
	f.minioUploads = true
	old := time.Now().Add(-48 * time.Hour)
	for i := 0; i < maxMultipartInspected; i++ {
		f.uploads = append(f.uploads, multipartUpload{fmt.Sprintf("x/%d", i), fmt.Sprint("f", i), old})
	}
	// Initiated after every foreign upload, so it is listed beyond the bound.
	f.uploads = append(f.uploads, multipartUpload{"lab/snapshots/projects/p/chunks/raw/" + strings.Repeat("a", 64), "own-old", old.Add(time.Hour)})
	report, e := s.AbortStaleMultipartUploads(context.Background(), 24*time.Hour)
	if e != nil || !report.Truncated || report.Aborted != 0 || report.SkippedOutside != maxMultipartInspected || report.Listed != 0 {
		t.Fatalf("%+v %v", report, e)
	}
	// Under the bound, the same single response is inspected completely.
	f.uploads = f.uploads[maxMultipartInspected-5:]
	report, e = s.AbortStaleMultipartUploads(context.Background(), 24*time.Hour)
	if e != nil || report.Truncated || report.Aborted != 1 || report.SkippedOutside != 5 {
		t.Fatalf("%+v %v", report, e)
	}
}

// On a key-ordered S3 provider the fallback starts at the installation prefix
// and stops once the listing has passed it, however many uploads follow.
func TestAbortStaleMultipartFallbackStopsAfterOwnedRange(t *testing.T) {
	s, f := newMaintenanceFixture(t)
	f.pageSize = 1
	old := time.Now().Add(-48 * time.Hour)
	f.uploads = similarPrefixUploads(old)
	for i := 0; i < 2*maxMultipartPages; i++ {
		f.uploads = append(f.uploads, multipartUpload{fmt.Sprintf("zz/%02d", i), fmt.Sprint("z", i), old})
	}
	report, e := s.AbortStaleMultipartUploads(context.Background(), 24*time.Hour)
	// Only "lab/snapshotsd/..." sorts between the marker and the next page.
	if e != nil || !report.Unprefixed || report.Truncated || report.Aborted != 0 || report.Listed != 0 || report.SkippedOutside != 1 {
		t.Fatalf("%+v %v", report, e)
	}
	if len(f.uploadLists) != 2 || f.uploadLists[1] != "|lab/snapshots/" {
		t.Fatalf("listings %v", f.uploadLists)
	}
}

// keyVariantUploads are old uploads whose keys resemble owned publication
// keys by case, Unicode look-alikes, path tricks, URL encoding, length or an
// invalid upload ID. None is owned, so none may ever be aborted.
func keyVariantUploads(old time.Time) []multipartUpload {
	hex := strings.Repeat("a", 64)
	chunk := "projects/p/chunks/raw/" + hex
	return []multipartUpload{
		{"LAB/snapshots/" + chunk, "v-case-root", old},
		{"lab/Snapshots/" + chunk, "v-case-prefix", old},
		{"lab/snapshot\u0455/" + chunk, "v-cyrillic-s", old},
		{"lab/snapshots\u2215" + chunk, "v-division-slash", old},
		{"lab%2Fsnapshots%2F" + chunk, "v-encoded-prefix", old},
		{"lab/snapshots/projects/p/chunks/RAW/" + hex, "v-case-raw", old},
		{"lab/snapshots/projects/p/chunks/raw/" + strings.ToUpper(hex), "v-case-hex", old},
		{"lab/snapshots/projects/p/chunks/raw/" + strings.Repeat("\uff41", 64), "v-fullwidth-hex", old},
		{"lab/snapshots/projects/p\u200b/chunks/raw/" + hex, "v-zero-width", old},
		{"lab/snapshots//" + chunk, "v-double-slash", old},
		{"lab/snapshots/./" + chunk, "v-dot", old},
		{"lab/snapshots/../snapshots/" + chunk, "v-dotdot", old},
		{"lab/snapshots/projects/../chunks/raw/" + hex, "v-dotdot-project", old},
		{"lab/snapshots/projects/p/chunks/raw%2F" + hex, "v-encoded-slash", old},
		{"lab/snapshots/projects/p/chunks/raw/%61" + strings.Repeat("a", 63), "v-encoded-hex", old},
		{"lab/snapshots/" + chunk + "/", "v-trailing-slash", old},
		{"lab/snapshots/" + chunk + "\n", "v-trailing-newline", old},
		{"lab/snapshots/" + chunk + ".part", "v-suffix", old},
		{"lab/snapshots/lab/snapshots/" + chunk, "v-nested-installation", old},
		{"lab/snapshots/projects/" + strings.Repeat("p", 129) + "/chunks/raw/" + hex, "v-long-project", old},
		{"lab/snapshots/" + strings.Repeat("x/", 400) + chunk, "v-long-key", old},
		{"lab/snapshots/" + chunk, "", old},
		{"lab/snapshots/" + chunk, strings.Repeat("i", maxMultipartUploadID+1), old},
	}
}

// Ownership stays byte-exact on the unprefixed fallback: no key variant is
// aborted, and the one owned stale upload is aborted by exactly the key and
// upload ID it was listed with, not a sibling upload of the same key.
func TestAbortStaleMultipartFallbackRejectsKeyVariants(t *testing.T) {
	s, f := newMaintenanceFixture(t)
	f.minioUploads = true
	old, recent := time.Now().Add(-48*time.Hour), time.Now().Add(-time.Minute)
	owned := "lab/snapshots/projects/p/chunks/raw/" + strings.Repeat("a", 64)
	variants := keyVariantUploads(old)
	f.uploads = append(append([]multipartUpload(nil), variants...),
		multipartUpload{owned, "own-recent-same-key", recent},
		multipartUpload{owned, "own-old", old.Add(time.Minute)},
	)
	report, e := s.AbortStaleMultipartUploads(context.Background(), 24*time.Hour)
	if e != nil || !report.Unprefixed || report.Aborted != 1 || report.SkippedRecent != 1 || report.Truncated || report.Listed+report.SkippedOutside != len(variants)+2 || report.SkippedForeign != report.Listed-2 {
		t.Fatalf("%+v %v", report, e)
	}
	if len(f.aborted) != 1 || f.aborted[0] != owned {
		t.Fatalf("aborted %v", f.aborted)
	}
	left := uploadsLeft(f)
	for _, v := range variants {
		if !left[v.id] && v.id != "" {
			t.Fatalf("variant %q aborted", v.id)
		}
	}
	if left["own-old"] || !left["own-recent-same-key"] || len(f.uploads) != len(variants)+1 {
		t.Fatalf("remaining %v", left)
	}
	// A provider that URL-encodes keys unasked is never trusted to have meant
	// an owned key: whatever the client makes of the encoding, no variant and
	// no foreign upload is aborted.
	s, f = newMaintenanceFixture(t)
	f.minioUploads, f.urlEncodedKeys = true, true
	f.uploads = append(append(keyVariantUploads(old), similarPrefixUploads(old)...), multipartUpload{owned, "own-recent", recent})
	report, e = s.AbortStaleMultipartUploads(context.Background(), 24*time.Hour)
	t.Logf("url-encoded listing %+v %v", report, e)
	if report.Aborted != 0 || len(f.aborted) != 0 {
		t.Fatalf("aborted on an encoded listing %+v %v", report, f.aborted)
	}
}

// A key-ordered fallback whose next marker stays in the owned range is still
// bounded by the page cap; when the range ends it reaches and aborts the owned
// stale upload.
func TestAbortStaleMultipartFallbackPageBound(t *testing.T) {
	old := time.Now().Add(-48 * time.Hour)
	owned := "lab/snapshots/projects/q/chunks/raw/" + strings.Repeat("a", 64)
	fill := func(f *maintenanceFixture, n int) {
		for i := 0; i < n; i++ {
			f.uploads = append(f.uploads, multipartUpload{fmt.Sprintf("lab/snapshots/projects/p/scratch/%03d", i), fmt.Sprint("s", i), old})
		}
		f.uploads = append(f.uploads, multipartUpload{owned, "own-old", old})
	}
	s, f := newMaintenanceFixture(t)
	f.prefixIgnored, f.pageSize = true, 1
	fill(f, 2*maxMultipartPages)
	report, e := s.AbortStaleMultipartUploads(context.Background(), 24*time.Hour)
	if e != nil || !report.Unprefixed || !report.Truncated || report.Aborted != 0 || report.Listed != maxMultipartPages || len(f.uploadLists) != 1+maxMultipartPages {
		t.Fatalf("%+v %v %d", report, e, len(f.uploadLists))
	}
	s, f = newMaintenanceFixture(t)
	f.prefixIgnored, f.pageSize = true, 1
	fill(f, 3)
	report, e = s.AbortStaleMultipartUploads(context.Background(), 24*time.Hour)
	if e != nil || !report.Unprefixed || report.Truncated || report.Aborted != 1 || report.SkippedForeign != 3 || len(f.aborted) != 1 || f.aborted[0] != owned {
		t.Fatalf("%+v %v %v", report, e, f.aborted)
	}
}

// An AWS-semantics provider may send empty pages with IsTruncated=true. The
// prefixed pass stays bounded and, once truncated, never falls back; when the
// empty pages end, the fallback runs once and stays bounded.
func TestAbortStaleMultipartEmptyTruncatedPrefixedPages(t *testing.T) {
	s, f := newMaintenanceFixture(t)
	old := time.Now().Add(-48 * time.Hour)
	f.uploads = similarPrefixUploads(old)
	f.emptyTruncatedPrefixed = 1 << 20
	report, e := s.AbortStaleMultipartUploads(context.Background(), 24*time.Hour)
	if e != nil || !report.Truncated || report.Unprefixed || report.Aborted != 0 || len(f.uploadLists) != maxMultipartPages {
		t.Fatalf("%+v %v %d", report, e, len(f.uploadLists))
	}
	for _, l := range f.uploadLists {
		if !strings.HasPrefix(l, "lab/snapshots/|") {
			t.Fatalf("unprefixed listing after a truncated prefixed pass: %v", f.uploadLists)
		}
	}
	s, f = newMaintenanceFixture(t)
	f.pageSize = 1
	f.uploads = similarPrefixUploads(old)
	f.emptyTruncatedPrefixed = 3
	report, e = s.AbortStaleMultipartUploads(context.Background(), 24*time.Hour)
	if e != nil || report.Truncated || !report.Unprefixed || report.Aborted != 0 || len(f.aborted) != 0 || len(f.uploadLists) != 4+1 {
		t.Fatalf("%+v %v %v", report, e, f.uploadLists)
	}
}

func pinnedPEM(server *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
}
func unrelatedCAPEM(t *testing.T) []byte {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "unrelated test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	raw, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
}
func TestPinnedCATLS(t *testing.T) {
	f := &maintenanceFixture{objects: map[string][]byte{}}
	chunk := key([]byte("tls"))
	f.objects["lab/snapshots/"+chunk] = []byte("tls")
	server := httptest.NewTLSServer(http.HandlerFunc(f.serve))
	defer server.Close()
	open := func(c Config) error {
		s, e := New(c, credentials())
		if e != nil {
			return e
		}
		defer s.Close()
		r, e := s.Open(context.Background(), chunk)
		if e != nil {
			return e
		}
		raw, e := io.ReadAll(r)
		r.Close()
		if e == nil && string(raw) != "tls" {
			e = errors.New("wrong bytes")
		}
		return e
	}
	c := config(server.URL)
	c.AllowLoopbackHTTP = false
	if e := open(c); !errors.Is(e, ErrUnavailable) {
		t.Fatalf("system roots accepted a private test CA: %v", e)
	}
	c.RootCAPEM = unrelatedCAPEM(t)
	if e := open(c); !errors.Is(e, ErrUnavailable) {
		t.Fatalf("wrong pinned CA accepted: %v", e)
	}
	c.RootCAPEM = pinnedPEM(server)
	if e := open(c); e != nil {
		t.Fatalf("pinned CA rejected: %v", e)
	}
	for name, raw := range map[string][]byte{
		"garbage":   []byte("not pem"),
		"key":       pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}),
		"bad-cert":  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2}}),
		"trailing":  append(pinnedPEM(server), []byte("junk")...),
		"too-large": bytes.Repeat([]byte("A"), 65537),
	} {
		c.RootCAPEM = raw
		if _, e := New(c, credentials()); !errors.Is(e, ErrInvalid) {
			t.Fatalf("%s accepted", name)
		}
	}
	// Pinned trust never enables plaintext, even on loopback.
	h := config("http://127.0.0.1:9")
	h.RootCAPEM = pinnedPEM(server)
	if _, e := New(h, credentials()); !errors.Is(e, ErrInvalid) {
		t.Fatal("pinned CA accepted with plaintext endpoint")
	}
	// Plaintext remains refused for non-loopback endpoints regardless of opt-in.
	for _, endpoint := range []string{"http://storage.example", "http://10.0.0.1:8333", "http://[::ffff:10.0.0.1]:8333"} {
		if _, e := New(config(endpoint), credentials()); !errors.Is(e, ErrInvalid) {
			t.Fatalf("%s accepted", endpoint)
		}
	}
}

func TestAbortStaleMultipartRequiresNoSuchUploadForAbsence(t *testing.T) {
	for _, code := range []string{"NoSuchUpload", "NoSuchBucket", "NoSuchKey"} {
		t.Run(code, func(t *testing.T) {
			s, f := newMaintenanceFixture(t)
			f.abort404 = code
			f.uploads = []multipartUpload{{"lab/snapshots/" + key([]byte("x")), "u1", time.Now().Add(-48 * time.Hour)}}
			report, err := s.AbortStaleMultipartUploads(context.Background(), 24*time.Hour)
			if code == "NoSuchUpload" {
				if err != nil || report.AlreadyAbsent != 1 {
					t.Fatalf("missing upload: %+v, %v", report, err)
				}
			} else if !errors.Is(err, ErrUnavailable) || report.AlreadyAbsent != 0 {
				t.Fatalf("unexpected absence: %+v, %v", report, err)
			}
		})
	}
}

func TestMultipartResumedFallback(t *testing.T) {
	const prefix = "lab/snapshots/"
	old := time.Now().Add(-48 * time.Hour)
	owned := prefix + "projects/q/chunks/raw/" + strings.Repeat("a", 64)
	t.Run("empty_prefixed_windows", func(t *testing.T) {
		s, f := newMaintenanceFixture(t)
		f.prefixIgnored = true
		f.emptyTruncatedPrefixed = 2 * maxMultipartPages
		f.uploads = []multipartUpload{
			{owned, "stale", old},
			{owned, "recent", time.Now()},
			{prefix + "scratch", "foreign", old},
		}
		var cursor MultipartCursor
		for i := 1; i <= 2; i++ {
			r, err := s.SweepMultipart(t.Context(), 24*time.Hour, &cursor)
			if err != nil || !r.Truncated || r.Unprefixed || r.Listed != 0 || cursor.key == "" || len(f.uploadLists) != i*maxMultipartPages {
				t.Fatal("unexpected empty window", i, r, err)
			}
		}
		before := len(f.uploadLists)
		marker := cursor.key
		r, err := s.SweepMultipart(t.Context(), 24*time.Hour, &cursor)
		if err != nil || r != (MultipartCleanup{Unprefixed: true, Listed: 3, SkippedForeign: 1, SkippedRecent: 1, Aborted: 1}) ||
			cursor != (MultipartCursor{}) || len(f.aborted) != 1 || f.aborted[0] != owned || len(f.uploads) != 2 || f.uploads[0].id != "recent" {
			t.Fatal("missing or unsafe fallback", r, err)
		}
		if len(f.uploadLists) != before+2 || f.uploadLists[before] != prefix+"|"+marker || f.uploadLists[before+1] != "|"+prefix {
			t.Fatal("expected one fresh fallback", f.uploadLists)
		}
	})

	for _, mode := range []string{"nonempty_prefix", "empty_fallback_tail", "earlier_fallback_marker"} {
		t.Run(mode, func(t *testing.T) {
			s, f := newMaintenanceFixture(t)
			fallback := mode != "nonempty_prefix"
			f.prefixIgnored, f.pageSize = fallback, 1
			for i := 0; i < maxMultipartPages; i++ {
				f.uploads = append(f.uploads, multipartUpload{fmt.Sprintf("%sprojects/p/scratch/%03d", prefix, i), "ignored", old})
			}
			f.uploads = append(f.uploads, multipartUpload{owned, "stale", old})
			var cursor MultipartCursor
			r, err := s.SweepMultipart(t.Context(), 24*time.Hour, &cursor)
			if err != nil || !r.Truncated || r.Unprefixed != fallback || r.SkippedForeign != maxMultipartPages || cursor.key == "" {
				t.Fatal("failed to establish continuation", r, err)
			}
			before := len(f.uploadLists)
			if mode == "earlier_fallback_marker" {
				f.earlierFallbackMarker = true
				f.uploads = append(f.uploads, multipartUpload{"zz/other", "other", old})
			} else {
				// The outstanding upload completes before the next request.
				f.uploads = nil
			}
			r, err = s.SweepMultipart(t.Context(), 24*time.Hour, &cursor)
			if mode == "earlier_fallback_marker" {
				if !errors.Is(err, ErrUnavailable) {
					t.Fatal("accepted a regressing fallback marker", r, err)
				}
			} else if err != nil || r != (MultipartCleanup{Unprefixed: fallback}) {
				t.Fatal("unexpected terminal pass", r, err)
			}
			if len(f.uploadLists) != before+1 || len(f.aborted) != 0 || cursor != (MultipartCursor{}) {
				t.Fatal("repeated fallback or advanced past inconsistent listing", f.uploadLists, r)
			}
		})
	}
}

func TestMultipartCursorAdvancesAcrossSkippedPages(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		t.Run(fmt.Sprintf("fallback=%t", fallback), func(t *testing.T) {
			s, f := newMaintenanceFixture(t)
			f.prefixIgnored, f.pageSize = fallback, 1
			old := time.Now().Add(-48 * time.Hour)
			for i := 0; i < 2*maxMultipartPages; i++ {
				f.uploads = append(f.uploads, multipartUpload{fmt.Sprintf("lab/snapshots/projects/p/scratch/%03d", i), fmt.Sprint("s", i), old})
			}
			owned := "lab/snapshots/projects/q/chunks/raw/" + strings.Repeat("a", 64)
			f.uploads = append(f.uploads, multipartUpload{owned, "own-old", old})
			var cursor MultipartCursor
			for i := 1; i <= 2; i++ {
				before := len(f.uploadLists)
				r, err := s.SweepMultipart(t.Context(), 24*time.Hour, &cursor)
				want := maxMultipartPages
				if i == 1 && fallback {
					want++
				}
				if err != nil || !r.Truncated || r.Aborted != 0 || r.SkippedForeign != maxMultipartPages || r.Unprefixed != fallback || len(f.uploadLists)-before != want || cursor.id != fmt.Sprint("s", i*maxMultipartPages-1) {
					t.Fatalf("pass %d: %+v %v", i, r, err)
				}
			}
			saved := cursor
			failed := cursor
			f.failList = true
			if _, err := s.SweepMultipart(t.Context(), 24*time.Hour, &failed); err == nil || failed != (MultipartCursor{}) {
				t.Fatal("failed listing retained a marker", err)
			}
			f.failList = false
			r, err := s.SweepMultipart(t.Context(), 24*time.Hour, &cursor)
			if err != nil || r.Truncated || r.Aborted != 1 || len(f.aborted) != 1 || f.aborted[0] != owned || cursor != (MultipartCursor{}) {
				t.Fatal(r, err)
			}
			// A different endpoint must never receive the original provider's marker.
			other, g := newMaintenanceFixture(t)
			if _, err = other.SweepMultipart(t.Context(), 24*time.Hour, &saved); err != nil || len(g.uploadLists) == 0 || g.uploadLists[0] != "lab/snapshots/|" || saved != (MultipartCursor{}) {
				t.Fatal(g.uploadLists, err)
			}
		})
	}
}

// A well-formed 200 response can still be incomplete. An omitted manifest
// could be the only reference protecting the listed chunk.
func TestIncompleteMaintenancePages(t *testing.T) {
	const terminal = "<IsTruncated>false</IsTruncated>"
	const grouped = terminal + "<CommonPrefixes><Prefix>hidden/</Prefix></CommonPrefixes>"
	for _, tc := range []struct{ name, kind, old, replacement string }{
		{"missing truncation", "publications", terminal, ""},
		{"missing count", "publications", "<KeyCount>0</KeyCount>", ""},
		{"missing row", "publications", "<KeyCount>0</KeyCount>", "<KeyCount>1</KeyCount>"},
		{"grouped results", "publications", terminal, grouped},
		{"terminal continuation", "publications", terminal, terminal + "<NextContinuationToken>more</NextContinuationToken>"},
		{"wrong prefix", "publications", terminal, terminal + "<Prefix>other/</Prefix>"},
		{"wrong bucket", "publications", "snapshot-test", "other-bucket"},
		{"wrong cursor", "publications", terminal, terminal + "<StartAfter>other</StartAfter>"},
		{"missing chunk truncation", "chunks", terminal, ""},
		{"wrong upload prefix", "uploads", terminal, terminal + "<Prefix>other/</Prefix>"},
		{"wrong upload bucket", "uploads", "snapshot-test", "other-bucket"},
		{"terminal upload cursor", "uploads", terminal, terminal + "<NextKeyMarker>other</NextKeyMarker><NextUploadIdMarker>old</NextUploadIdMarker>"},
		{"wrong key marker", "uploads", terminal, terminal + "<KeyMarker>other</KeyMarker>"},
		{"wrong upload id marker", "uploads", terminal, terminal + "<UploadIdMarker>other</UploadIdMarker>"},
		{"missing next upload id", "uploads", terminal, "<IsTruncated>true</IsTruncated><NextKeyMarker>next</NextKeyMarker>"},
		{"oversize upload cursor", "uploads", terminal, "<IsTruncated>true</IsTruncated><NextKeyMarker>" + strings.Repeat("x", 1025) + "</NextKeyMarker><NextUploadIdMarker>old</NextUploadIdMarker>"},
		{"missing upload truncation", "uploads", terminal, ""},
		{"grouped uploads", "uploads", terminal, grouped},
		{"missing upload marker", "uploads", terminal, "<IsTruncated>true</IsTruncated>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chunk := "lab/snapshots/projects/project-a/chunks/raw/" + strings.Repeat("a", 64)
			f := &maintenanceFixture{objects: map[string][]byte{chunk: []byte("x")}, pageSize: 10,
				uploads: []multipartUpload{{chunk, "old", time.Now().Add(-48 * time.Hour)}}}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Errorf("unexpected mutation %s", r.Method)
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				q := r.URL.Query()
				response := httptest.NewRecorder()

				f.serve(response, r)
				body := response.Body.String()
				if (tc.kind == "uploads" && q.Has("uploads")) || strings.HasSuffix(q.Get("prefix"), "/"+tc.kind+"/") {
					if !strings.Contains(body, tc.old) {
						t.Error("fixture did not contain expected field")
					}
					body = strings.Replace(body, tc.old, tc.replacement, 1)
				}
				w.Header().Set("Content-Type", "application/xml")
				w.WriteHeader(response.Code)
				fmt.Fprint(w, body)
			}))
			defer server.Close()
			store, err := New(config(server.URL), credentials())
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			switch tc.kind {
			case "uploads":
				var cursor MultipartCursor
				got, err := store.SweepMultipart(t.Context(), 24*time.Hour, &cursor)
				if !errors.Is(err, ErrUnavailable) || got != (MultipartCleanup{}) || cursor != (MultipartCursor{}) {
					t.Fatal("partial upload listing advanced cleanup", got, err)
				}
			default:
				engine, err := snapshotpublication.New(store)
				if err != nil {
					t.Fatal(err)
				}
				id := strings.Repeat("b", 32)
				spec, _ := sdkPairPublisher(t.Context(), engine, snapshotexport.Version, id, []byte("root"), []byte("data"))
				plan := snapshotpublication.CollectionPlan{Sweep: true, Target: snapshotpublication.ManifestRef{
					ID: id, Version: snapshotexport.Version, Source: spec,
				}}
				report, err := engine.Collect(t.Context(), store, plan)
				if !errors.Is(err, snapshotpublication.ErrRetained) || !errors.Is(err, ErrUnavailable) ||
					report.DeletedChunks != 0 || report.ManifestDeleted || report.ManifestAbsenceChecked {
					t.Fatal("partial evidence allowed collection", report, err)
				}
			}
		})
	}
}
