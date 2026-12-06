package release

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzDecodeCompat checks the strict reader's acceptance property independently of
// its implementation: any accepted input is valid UTF-8 JSON, is exactly one object
// with exactly the nine version 1 record keys, or those and security_epoch for
// version 2, each appearing once, re-encodes to the same bytes, ends in one LF, and
// binds the manifest's release and source commit.
func FuzzDecodeCompat(f *testing.F) {
	m := Manifest{Version: "v1.2.3", SourceCommit: strings.Repeat("a", 40)}
	f.Add([]byte(compatGolden))
	f.Add([]byte(strings.Replace(compatGolden, `"version":1`, `"version": 1`, 1)))
	f.Add([]byte(strings.Replace(compatGolden, `{"version":1,`, `{"version":1,"version":1,`, 1)))
	f.Add([]byte(strings.Replace(compatGolden, `"fc-1.16"`, `"fc\u002d1.16"`, 1)))
	f.Add([]byte(strings.Replace(compatGolden, `"fc-1.16"`, "\"fc-1.16\xff\"", 1)))
	f.Add([]byte(strings.Replace(compatGolden, `75`, `7.5e1`, 1)))
	f.Add([]byte("\ufeff" + compatGolden))
	f.Add([]byte(compatV2Golden))
	f.Add([]byte(strings.Replace(compatV2Golden, `"security_epoch":3`, `"security_epoch":03`, 1)))
	f.Add([]byte(strings.Replace(compatV2Golden, `"security_epoch":3`, `"security_epoch":-0`, 1)))
	f.Add([]byte(strings.Replace(compatV2Golden, `"security_epoch":3`, `"security_epoch":65536`, 1)))
	f.Add([]byte(strings.Replace(compatV2Golden, `"version":2`, `"version":1`, 1)))
	f.Add([]byte(strings.Replace(compatGolden, `"version":1`, `"version":2`, 1)))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, e := DecodeCompat(b, m)
		if e != nil {
			return
		}
		if !utf8.Valid(b) || !json.Valid(b) || len(b) > MaxCompatBytes || !bytes.HasSuffix(b, []byte("}\n")) || bytes.Count(b, []byte("\n")) != 1 {
			t.Fatalf("accepted non-canonical bytes %q", b)
		}
		if c.Release != m.Version || c.SourceCommit != m.SourceCommit {
			t.Fatalf("accepted a record for another release %q", b)
		}
		d := json.NewDecoder(bytes.NewReader(b))
		if tok, e := d.Token(); e != nil || tok != json.Delim('{') {
			t.Fatalf("accepted a non-object %q", b)
		}
		seen := map[string]bool{}
		for d.More() {
			tok, e := d.Token()
			key, ok := tok.(string)
			if e != nil || !ok || seen[key] {
				t.Fatalf("accepted a duplicate or invalid key %q", b)
			}
			seen[key] = true
			var raw json.RawMessage
			if e = d.Decode(&raw); e != nil || bytes.Equal(raw, []byte("null")) {
				t.Fatalf("accepted a null or invalid value %q", b)
			}
		}
		want := []string{"version", "release", "source_commit", "cp_min_schema_version", "node_rollback_floor", "helper_start_writes_state", "preflight_digest_version", "snapshot_format", "transition_from"}
		switch {
		case c.Version == 1 && !seen["security_epoch"]:
		case c.Version == 2 && seen["security_epoch"]:
			want = append(want, "security_epoch")
			if c.Epoch() < 0 || c.Epoch() > MaxSecurityEpoch {
				t.Fatalf("accepted an out-of-range epoch %q", b)
			}
		default:
			t.Fatalf("accepted version %d with epoch key %v: %q", c.Version, seen["security_epoch"], b)
		}
		if len(seen) != len(want) {
			t.Fatalf("accepted %d keys %q", len(seen), b)
		}
		for _, k := range want {
			if !seen[k] {
				t.Fatalf("accepted without %s: %q", k, b)
			}
		}
		again, e := CanonicalCompat(c)
		if e != nil || !bytes.Equal(again, b) {
			t.Fatalf("accepted bytes that do not re-encode identically %q", b)
		}
	})
}
