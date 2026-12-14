package hostruntime

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

func TestSuspendReceiptProof(t *testing.T) {
	collect, _ := checkpointCollectFixture()
	r := collect.Target
	exit := &r.SourceExit
	exit.ReceiptSHA256 = snapshotHash(struct {
		Manifest string
		Runtime  checkpoint.RuntimeIdentity
		ExitedAt time.Time
	}{r.Manifest.SHA256(), exit.Runtime, exit.ExitedAt})
	r.CompletedAt = exit.ExitedAt.Add(time.Millisecond)
	p := suspendReceiptProof{
		Original: r.Command, Runtime: exit.Runtime, ExpectedSHA256: snapshotHash(r),
		Owner: checkpoint.Ownership{
			Version: 1, Revision: 1, Phase: "source_exited", SourceExit: exit,
			CheckpointID: r.Manifest.CheckpointID, ManifestSHA256: r.Manifest.SHA256(),
		},
	}
	encode := func(result SuspendResult) []byte {
		t.Helper()
		raw, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	raw := encode(r)
	if err := p.verify(raw); err != nil {
		t.Fatal(err)
	}
	refuse := func(proof suspendReceiptProof, data []byte) {
		t.Helper()
		if err := proof.verify(data); err != ErrRecoveryRequired {
			t.Fatalf("got %v, want recovery required", err)
		}
	}
	later := r
	later.CompletedAt = r.CompletedAt.Add(time.Millisecond)
	if !later.ValidFor(p.Original) {
		t.Fatal("second receipt must be independently valid")
	}
	refuse(p, encode(later))

	for name, change := range map[string]func(*suspendReceiptProof){
		"missing pin":         func(q *suspendReceiptProof) { q.ExpectedSHA256 = "" },
		"invalid intent":      func(q *suspendReceiptProof) { q.Original.Version++ },
		"different intent":    func(q *suspendReceiptProof) { q.Original.IssuedAt = q.Original.IssuedAt.Add(-time.Second) },
		"runtime incarnation": func(q *suspendReceiptProof) { q.Runtime.StartTicks++ },
		"foreign manifest":    func(q *suspendReceiptProof) { q.Owner.ManifestSHA256 = strings.Repeat("a", 64) },
		"missing exit":        func(q *suspendReceiptProof) { q.Owner.SourceExit = nil },
		"different exit": func(q *suspendReceiptProof) {
			e := *q.Owner.SourceExit
			e.ExitedAt = e.ExitedAt.Add(time.Millisecond)
			q.Owner.SourceExit = &e
		},
		"retired": func(q *suspendReceiptProof) { q.Owner.Phase = "retired"; q.Owner.Revision = 2 },
		"retry":   func(q *suspendReceiptProof) { q.Owner.Version = 2; q.Owner.Phase = "resume_retryable" },
	} {
		t.Run(name, func(t *testing.T) {
			q := p
			change(&q)
			if err := q.verify(raw); err != ErrRecoveryRequired {
				t.Fatalf("got %v, want recovery required", err)
			}
		})
	}

	// Even a matching external digest cannot bless malformed journal bytes.
	for name, data := range map[string][]byte{
		"empty": nil, "oversize": bytes.Repeat([]byte{' '}, 65537),
		"truncated": raw[:len(raw)-1], "newline": append(bytes.Clone(raw), '\n'),
		"trailing value": append(bytes.Clone(raw), '[', ']'),
		"unknown":        append([]byte(`{"extra":1,`), raw[1:]...),
		"duplicate":      append([]byte(`{"version":1,`), raw[1:]...),
		"case":           bytes.Replace(raw, []byte(`"version"`), []byte(`"Version"`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			q := p
			q.ExpectedSHA256 = fmt.Sprintf("%x", sha256.Sum256(data))
			if err := q.verify(data); err != ErrRecoveryRequired {
				t.Fatalf("got %v, want recovery required", err)
			}
		})
	}
	forged := r
	forged.SourceExit.ReceiptSHA256 = strings.Repeat("f", 64)
	q := p
	q.Owner.SourceExit = &forged.SourceExit
	q.ExpectedSHA256 = snapshotHash(forged)
	if !forged.ValidFor(p.Original) || !q.Owner.ValidFor(forged.Manifest) {
		t.Fatal("fixture must pass shape validation")
	}
	refuse(q, encode(forged))
}
