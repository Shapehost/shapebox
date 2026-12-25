package cprecovery

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRejectedUnsealCannotBecomeVerifiedBackup(t *testing.T) {
	key := filepath.Join(privateDir(t), "backup.key")
	if err := GenerateWrappingKey(key); err != nil {
		t.Fatal(err)
	}
	// Place the last dump byte at the end of the first frame. The final
	// frame then contains only the two tar end blocks. Losing it leaves
	// every member intact but no authenticated end of stream.
	dir, _ := bigBackup(t, sealFrame)
	var members [][2]string
	offset := 512 // dump header
	for _, name := range sealOrder {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if name == dumpFile {
			raw = raw[:sealFrame-offset]
		} else {
			offset += 512 + (len(raw)+511)/512*512
		}
		members = append(members, [2]string{name, string(raw)})
	}
	var manifest BackupManifest
	if err := strictJSON([]byte(members[0][1]), &manifest); err != nil {
		t.Fatal(err)
	}
	dump := []byte(members[3][1])
	manifest.Files[dumpFile] = FileDigest{SHA256: sha256Hex(dump), Bytes: int64(len(dump))}
	rawManifest, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	members[0][1] = string(rawManifest) + "\n"
	good := sealMembers(t, key, members)
	out := filepath.Join(privateDir(t), "complete")
	pin := sha256Hex([]byte(members[0][1]))
	if _, err := OpenSealed(good, key, pin, out); err != nil {
		t.Fatal(err)
	}
	if v, err := VerifyBackup(out); err != nil || v.ManifestSHA256 != pin {
		t.Fatalf("complete fixture does not verify with the original manifest: %v", err)
	}
	raw, err := os.ReadFile(good)
	if err != nil {
		t.Fatal(err)
	}
	first := bytes.IndexByte(raw, '\n') + 1
	end := first + 4 + int(binary.BigEndian.Uint32(raw[first:first+4]))
	if len(raw)-end != 4+1024+16 { // size, two tar blocks and GCM tag
		t.Fatal("fixture requires a separate final frame")
	}
	truncated := filepath.Join(privateDir(t), sealedFile)
	writeSecret(t, truncated, raw[:end])
	extra := sealMembers(t, key, append(members, [2]string{"extra", "x"}))
	for _, tc := range []struct{ name, path, pin string }{
		{"missing final frame", truncated, ""},
		{"extra member", extra, ""},
		{"different pinned manifest", good, strings.Repeat("0", 64)},
		{"malformed pin", good, strings.Repeat("Z", 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := filepath.Join(privateDir(t), "restore")
			if _, err := OpenSealed(tc.path, key, tc.pin, out); !errors.Is(err, ErrRefused) {
				t.Fatalf("unseal: %v", err)
			}
			if tc.pin != "" {
				if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("unexpected output directory after pin refusal: %v", err)
				}
			}
			if _, err := VerifyBackup(out); err == nil {
				t.Fatal("rejected unseal passed backup verification")
			}
			if _, err := os.Lstat(filepath.Join(out, manifestFile)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unexpected manifest after refusal: %v", err)
			}
		})
	}
}
