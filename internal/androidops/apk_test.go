package androidops

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"math/rand"
	"testing"
)

func manifestFixture(pkg string, utf8Pool bool) []byte {
	values := []string{"manifest", "package", pkg}
	stringsData := []byte{}
	offsets := []uint32{}
	for _, s := range values {
		offsets = append(offsets, uint32(len(stringsData)))
		if utf8Pool {
			stringsData = append(stringsData, byte(len(s)), byte(len(s)))
			stringsData = append(stringsData, []byte(s)...)
			stringsData = append(stringsData, 0)
		} else {
			v := encodeUTF16(s)
			stringsData = append(stringsData, byte(len(v)/2), 0)
			stringsData = append(stringsData, v...)
			stringsData = append(stringsData, 0, 0)
		}
	}
	for len(stringsData)%4 != 0 {
		stringsData = append(stringsData, 0)
	}
	pool := make([]byte, 40+len(stringsData))
	binary.LittleEndian.PutUint16(pool, 1)
	binary.LittleEndian.PutUint16(pool[2:], 28)
	binary.LittleEndian.PutUint32(pool[4:], uint32(len(pool)))
	binary.LittleEndian.PutUint32(pool[8:], 3)
	binary.LittleEndian.PutUint32(pool[20:], 40)
	if utf8Pool {
		binary.LittleEndian.PutUint32(pool[16:], 0x100)
	}
	for i, v := range offsets {
		binary.LittleEndian.PutUint32(pool[28+i*4:], v)
	}
	copy(pool[40:], stringsData)
	start := make([]byte, 56)
	binary.LittleEndian.PutUint16(start, 0x102)
	binary.LittleEndian.PutUint16(start[2:], 16)
	binary.LittleEndian.PutUint32(start[4:], 56)
	binary.LittleEndian.PutUint32(start[16:], 0xffffffff)
	binary.LittleEndian.PutUint16(start[24:], 20)
	binary.LittleEndian.PutUint16(start[26:], 20)
	binary.LittleEndian.PutUint16(start[28:], 1)
	binary.LittleEndian.PutUint32(start[36:], 0xffffffff)
	binary.LittleEndian.PutUint32(start[40:], 1)
	binary.LittleEndian.PutUint32(start[44:], 2)
	binary.LittleEndian.PutUint16(start[48:], 8)
	start[51] = 3
	binary.LittleEndian.PutUint32(start[52:], 2)
	end := make([]byte, 24)
	binary.LittleEndian.PutUint16(end, 0x103)
	binary.LittleEndian.PutUint16(end[2:], 16)
	binary.LittleEndian.PutUint32(end[4:], 24)
	raw := make([]byte, 8)
	binary.LittleEndian.PutUint16(raw, 3)
	binary.LittleEndian.PutUint16(raw[2:], 8)
	raw = append(raw, pool...)
	raw = append(raw, start...)
	raw = append(raw, end...)
	binary.LittleEndian.PutUint32(raw[4:], uint32(len(raw)))
	return raw
}
func apkFixture(t *testing.T, manifest []byte, count int) []byte {
	t.Helper()
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	for i := 0; i < count; i++ {
		f, e := z.Create("AndroidManifest.xml")
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.Write(manifest); e != nil {
			t.Fatal(e)
		}
	}
	if e := z.Close(); e != nil {
		t.Fatal(e)
	}
	return out.Bytes()
}
func TestAPKPackageReadsBoundedBinaryManifest(t *testing.T) {
	for _, utf8Pool := range []bool{true, false} {
		raw := apkFixture(t, manifestFixture("org.example.application", utf8Pool), 1)
		p, e := APKPackage(bytes.NewReader(raw), int64(len(raw)))
		if e != nil || p != "org.example.application" {
			t.Fatal(p, e)
		}
	}
}
func TestAPKPackageRejectsAmbiguousMissingAndMalformedManifest(t *testing.T) {
	valid := manifestFixture("org.example.application", true)
	for name, raw := range map[string][]byte{"duplicate": apkFixture(t, valid, 2), "missing": apkFixture(t, valid, 0), "malformed": apkFixture(t, []byte("not binary XML"), 1), "invalid package": apkFixture(t, manifestFixture("org.example;id", true), 1), "oversize manifest": apkFixture(t, make([]byte, maxManifest+1), 1)} {
		t.Run(name, func(t *testing.T) {
			if _, e := APKPackage(bytes.NewReader(raw), int64(len(raw))); e == nil {
				t.Fatal("accepted")
			}
		})
	}
	for i := range valid {
		mutated := append([]byte{}, valid...)
		mutated[i] ^= 0xff
		_, _ = manifestPackage(mutated)
	}
	random := rand.New(rand.NewSource(1))
	for i := 0; i < 1000; i++ {
		raw := make([]byte, random.Intn(256))
		random.Read(raw)
		_, _ = manifestPackage(raw)
	}
}
func TestAPKPackageRejectsResourceReference(t *testing.T) {
	raw := manifestFixture("org.example.app", true)
	poolSize := int(binary.LittleEndian.Uint32(raw[12:]))
	raw[8+poolSize+51] = 1
	apk := apkFixture(t, raw, 1)
	if _, e := APKPackage(bytes.NewReader(apk), int64(len(apk))); e == nil {
		t.Fatal("resource package accepted")
	}
}

func TestManifestStringPoolRejectsAggregateExpansion(t *testing.T) {
	for _, utf8Pool := range []bool{false, true} {
		const count = 16384
		const length = 32767
		header := 28 + count*4
		var encoded []byte
		if utf8Pool {
			encoded = []byte{0xff, 0xff, 0xff, 0xff}
			encoded = append(encoded, bytes.Repeat([]byte{'a'}, length)...)
			encoded = append(encoded, 0)
		} else {
			encoded = []byte{0xff, 0x7f}
			for i := 0; i < length; i++ {
				encoded = append(encoded, 'a', 0)
			}
			encoded = append(encoded, 0, 0)
		}
		pool := make([]byte, header+len(encoded))
		binary.LittleEndian.PutUint16(pool, 1)
		binary.LittleEndian.PutUint16(pool[2:], 28)
		binary.LittleEndian.PutUint32(pool[4:], uint32(len(pool)))
		binary.LittleEndian.PutUint32(pool[8:], count)
		binary.LittleEndian.PutUint32(pool[20:], uint32(header))
		if utf8Pool {
			binary.LittleEndian.PutUint32(pool[16:], 0x100)
		}
		copy(pool[header:], encoded)
		// All 16,384 entries point to one valid large string. This compact pool
		// previously expanded into hundreds of MiB of independently decoded copies.
		if len(pool) > maxManifest {
			t.Fatal("fixture is not compact")
		}
		if _, e := manifestStrings(pool); e == nil {
			t.Fatal("unbounded repeated-offset expansion", utf8Pool)
		}
	}
}
