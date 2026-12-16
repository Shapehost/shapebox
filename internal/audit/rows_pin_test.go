package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestRowsPinEncodingAndLimits(t *testing.T) {
	row := Row{Seq: 1, OccurredAt: time.Date(2026, 12, 16, 2, 0, 0, 0, time.FixedZone("east", 7200)), Details: []byte(`{"a": 1}`)}
	utc := row
	utc.OccurredAt = utc.OccurredAt.UTC()
	line, err := json.Marshal(utc)
	if err != nil {
		t.Fatal(err)
	}
	expected := sha256.Sum256(append(line, '\n'))
	p := rowPinWriter{digest: sha256.New(), size: (64 << 30) - int64(len(line)) - 1}
	if err := p.add(row); err != nil || p.size != 64<<30 || !bytes.Equal(p.digest.Sum(nil), expected[:]) {
		t.Fatal("wrong UTC bytes or inclusive limit", err)
	}
	if p.add(row) == nil || p.size != 64<<30 || !bytes.Equal(p.digest.Sum(nil), expected[:]) {
		t.Fatal("oversize stream advanced")
	}
	p = rowPinWriter{digest: sha256.New()}
	row.ActorID = strings.Repeat("x", (64<<10)-len(line))
	if err := p.add(row); err != nil || p.size != (64<<10)+1 {
		t.Fatal("maximum line rejected", err)
	}
	row.ActorID += "x"
	if p.add(row) == nil || p.size != (64<<10)+1 {
		t.Fatal("oversize line advanced")
	}
}
