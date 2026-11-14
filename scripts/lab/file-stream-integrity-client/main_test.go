package main

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func TestFixedCasesReachDistinctWireBoundaries(t *testing.T) {
	correct := sha256.Sum256(bytes.Repeat([]byte{'A'}, 131072))
	for _, name := range []string{"wrongdigest", "truncated", "missingterminal", "duplicateoffset", "oversizedheader"} {
		packets, close, e := cases(name)
		if e != nil {
			t.Fatal(e)
		}
		var data []byte
		for _, p := range packets {
			if len(p.Data) > 65536 {
				t.Fatal("unbounded message")
			}
			data = append(data, p.Data...)
		}
		switch name {
		case "wrongdigest":
			if close || len(data) != 131072 || sha256.Sum256(data) == correct || packets[len(packets)-1].Declared != 0 || packets[len(packets)-1].Offset != 131072 {
				t.Fatal("wrongdigest not terminated")
			}
		case "truncated":
			if !close || len(data) != 32768 || packets[0].Declared != 65536 {
				t.Fatal("not truncated")
			}
		case "missingterminal":
			if !close || sha256.Sum256(data) != correct || packets[len(packets)-1].Declared == 0 {
				t.Fatal("terminal present")
			}
		case "duplicateoffset":
			if close || packets[1].Offset != 0 {
				t.Fatal("not duplicate")
			}
		case "oversizedheader":
			if close || len(data) != 0 || packets[0].Declared != 65537 {
				t.Fatal("not oversized")
			}
		}
	}
	if _, _, e := cases("arbitrary"); e == nil {
		t.Fatal("unknown case")
	}
}
