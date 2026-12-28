package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

func cleanupInspectionTargetFixture(t *testing.T) CleanupDamageTarget {
	t.Helper()
	s, m, r := checkpointCommandFixture()
	src := m.Source
	exit := checkpoint.ExitProof{Runtime: checkpointRuntimeFixture(src.StartOperationID, src.StartCommandSHA256, s.Compatibility.HostBootID), ReceiptSHA256: strings.Repeat("b", 64), ExitedAt: m.CreatedAt.Add(time.Second)}
	suspended := SuspendResult{Version: 1, Command: s, Manifest: m, SourceExit: exit, CompletedAt: r.IssuedAt}
	c := CheckpointCleanupCommand{Version: 1, OperationID: strings.Repeat("12", 16), MachineID: src.MachineID, NodeID: src.NodeID, NodeGenerationSHA256: src.NodeGenerationSHA256, StartOperationID: src.StartOperationID, StartCommandSHA256: src.StartCommandSHA256, DiskOwnerOperationID: src.DiskOwnerOperationID, ProfileSHA256: src.ProfileSHA256, Checkpoints: []CheckpointPin{{CheckpointID: m.CheckpointID, ManifestSHA256: m.SHA256()}}}
	target := CleanupDamageTarget{c, suspended}
	if !target.Valid() {
		t.Fatal("invalid inspection fixture")
	}
	return target
}

func TestCleanupInspectionResponse(t *testing.T) {
	target := cleanupInspectionTargetFixture(t)
	c := target.Cleanup
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := strings.Repeat("ab", 16)
	for _, kind := range []string{"valid", "continuation", "wrong_first", "unbound", "prior_nonce", "other_delete", "ordinary_cleanup", "expired", "future", "signature", "duplicate", "unknown", "newline", "oversize", "blocked", "canceled"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if kind == "canceled" {
				cancel()
			}
			issued := time.Now().UTC()
			if kind == "expired" {
				issued = issued.Add(-time.Minute)
			}
			if kind == "future" {
				issued = issued.Add(4 * time.Second)
			}
			q := CleanupInspection{target, nonce, issued, issued.Add(30 * time.Second), ""}
			if kind == "prior_nonce" {
				q.Challenge = strings.Repeat("b", 32)
			}
			if kind == "other_delete" {
				q.Target.Cleanup.OperationID = strings.Repeat("13", 16)
			}
			scope := executiongrant.CheckpointCleanupInspectionScope
			if kind == "ordinary_cleanup" {
				scope = executiongrant.CheckpointCleanupScope
			}
			first, previous := nonce, ""
			if kind == "continuation" || kind == "wrong_first" || kind == "unbound" {
				first, previous = strings.Repeat("1", 32), strings.Repeat("2", 32)
				q.PreviousChallenge = previous
			}
			digest := q.GrantSHA256(q.Challenge)
			if previous != "" {
				digest = q.GrantSHA256(first)
			}
			if kind == "wrong_first" {
				first = strings.Repeat("3", 32)
			}
			if kind == "unbound" {
				digest = q.SHA256()
			}
			g, err := signer.SignCheckpoint(scope, digest, c.NodeID, c.NodeGenerationSHA256, q.Target.Cleanup.OperationID, issued, q.ExpiresAt)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "signature" {
				g.Signature = strings.Repeat("a", len(g.Signature))
			}
			raw, err := json.Marshal(g)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "duplicate":
				raw = append([]byte(`{"signature":"`+g.Signature+`",`), raw[1:]...)
			case "unknown":
				raw = bytes.Replace(raw, []byte(`"payload":{`), []byte(`"payload":{"extra":0,`), 1)
			case "newline":
				raw = append(raw, '\n')
			case "oversize":
				raw = bytes.Repeat([]byte(" "), damageInspectionGrantMaxBytes*2)
			}
			reader := bytes.NewReader(raw)
			calls := 0
			got, err := receiveCleanupInspection(ctx, target, signer.PublicKey(), nonce, first, previous, func(call context.Context, challenge string) (io.ReadCloser, error) {
				calls++
				if deadline, ok := call.Deadline(); !ok || time.Until(deadline) > executiongrant.CheckpointMaxLifetime {
					t.Fatal("unbounded inspection request")
				}
				if challenge != nonce {
					t.Fatal("challenge changed")
				}
				if kind == "blocked" {
					pipe, writer := io.Pipe()
					t.Cleanup(func() { writer.Close() })
					go func() { _, _ = writer.Write([]byte("{")); cancel() }()
					return pipe, nil
				}
				return io.NopCloser(reader), nil
			})
			if calls > 1 || (calls == 0) != (kind == "canceled") {
				t.Fatal("unexpected attempts", calls)
			}
			if kind == "oversize" && reader.Len() != len(raw)-damageInspectionGrantMaxBytes-1 {
				t.Fatal("unbounded read")
			}
			if kind == "valid" || kind == "continuation" {
				if err != nil || got.SHA256() != q.SHA256() {
					t.Fatal("grant round trip", err)
				}
			} else if err == nil || got.Challenge != "" || got.Target.Cleanup.OperationID != "" {
				t.Fatal("accepted or partial inspection", err)
			}
		})
	}
}
