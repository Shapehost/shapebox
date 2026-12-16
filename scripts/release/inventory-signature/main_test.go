//go:build linux || darwin

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

const evidence = "../../../docs/reports/evidence"

func TestInventorySignature(t *testing.T) {
	var msg bytes.Buffer
	if err := run([]string{"prepare", evidence, dec15}, &msg); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(msg.Bytes())) != "e33f425601490b912f6608d4dc135ea1bdfada046b3bcb5d4a14f2690be50b99" {
		t.Fatal("message changed")
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := hex.EncodeToString(pub)
	sign := func(input []byte) string { return hex.EncodeToString(ed25519.Sign(private, input)) }
	sig := sign(msg.Bytes())
	var out bytes.Buffer
	if err := run([]string{"verify", evidence, dec15, key, sig}, &out); err != nil || out.Len() == 0 {
		t.Fatal("verification failed", err)
	}
	newer, err := message(evidence, dec16)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(newer)) != "86bf9456581357562126f9fe1add264211fa2429303180d83477707d8f2dbd6a" {
		t.Fatal("second inventory changed", err)
	}
	out.Reset()
	if err := run([]string{"verify", evidence, dec16, key, sign(newer)}, &out); err != nil || out.Len() == 0 {
		t.Fatal("second verification failed", err)
	}
	wrongDomain := bytes.Replace(msg.Bytes(), []byte(domain), []byte("shapebox/release-manifest/v1\x00"), 1)
	for _, args := range [][]string{
		{"verify", evidence, dec15, key, sign(wrongDomain)},
		{"verify", evidence, dec16, key, sig},
		{"verify", evidence, dec15, key, sign(newer)},
		{"verify", evidence, dec15, key, sign(append(bytes.Clone(msg.Bytes()), '\n'))},
		{"verify", evidence, dec15, key, sig[:126]},
		{"verify", evidence, dec15, key[:62], sig},
		{"verify", evidence, dec15, hex.EncodeToString(other), sig},
		{"verify", evidence, dec15[:9], key, sig},
		{"verify", evidence, dec15, key},
		{"verify", evidence, dec15, key, sig, "extra"},
		{"prepare", evidence, "unknown"},
	} {
		out.Reset()
		if err := run(args, &out); err == nil || out.Len() != 0 {
			t.Fatal("accepted invalid request")
		}
	}
}

func TestAllRecordsRequired(t *testing.T) {
	for source, count := range map[string]int{dec15: 4, dec16: 6} {
		t.Run(source, func(t *testing.T) { checkRecords(t, source, count) })
	}
}
func checkRecords(t *testing.T, source string, count int) {
	dir := t.TempDir()
	docs, err := reviewed(source)
	if err != nil || len(docs) != count {
		t.Fatal("unexpected record count", err)
	}
	copyRecord := func(name string) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(evidence, name))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, item := range docs {
		copyRecord(item.Name)
	}
	if _, err := message(dir, source); err != nil {
		t.Fatal(err)
	}
	refused := func() {
		t.Helper()
		var output bytes.Buffer
		if err := run([]string{"prepare", dir, source}, &output); err == nil || output.Len() != 0 {
			t.Fatal("accepted changed evidence")
		}
	}
	for _, item := range docs {
		path := filepath.Join(dir, item.Name)
		if err := os.Rename(path, path+".old"); err != nil {
			t.Fatal(err)
		}
		refused()
		if err := os.Symlink(item.Name+".old", path); err != nil {
			t.Fatal(err)
		}
		refused()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
		refused()
		copyRecord(item.Name)
	}
}
