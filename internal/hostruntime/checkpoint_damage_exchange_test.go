package hostruntime_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

func TestDamageInspectionExchange(t *testing.T) {
	r := transitiontest.OrdinaryResume()
	r.MachineCommandSHA256 = strings.Repeat("a", 64)
	_, f := transitiontest.DamageFence(r, strings.Repeat("e", 32), strings.Repeat("ef", 16))
	history := make([]hostruntime.CheckpointDamageObservation, 64)
	for i := range history {
		o := transitiontest.DamageObservation(r, fmt.Sprintf("%032x", i+1))
		o.Probe.IssuedAt = r.IssuedAt.Add(time.Duration(i) * 10 * time.Minute)
		o.Probe.ExpiresAt = o.Probe.IssuedAt.Add(hostruntime.CheckpointDamageProbeWindow)
		o.Diagnosis.ObservedAt = o.Probe.IssuedAt
		o.RequestSHA256 = o.Probe.SHA256()
		history[i] = o
	}
	f.Command.Observation = history[63]
	f.Diagnosis = f.Command.Observation.Diagnosis
	f.Command.IssuedAt = f.Diagnosis.ObservedAt
	f.CommandSHA256 = f.Command.SHA256()
	f.CompletedAt = f.Command.IssuedAt
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	node, gen := r.Manifest.Source.NodeID, r.Identity.NodeGenerationSHA256

	var previous string
	for _, kind := range []string{"valid", "replay", "other_checkpoint", "other_fence", "expired", "bad_signature", "duplicate", "nested_unknown", "trailing", "oversize", "count", "canceled", "blocked_read", "fetch_error"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			id, sha := r.Manifest.CheckpointID, f.SHA256()
			if kind == "other_checkpoint" {
				id = strings.Repeat("7", 32)
			}
			if kind == "other_fence" {
				sha = strings.Repeat("7", 64)
			}
			var saved []byte
			calls := 0
			fetch := func(ctx context.Context, nonce string) (io.ReadCloser, error) {
				calls++
				if nonce == previous || len(nonce) != 32 {
					t.Fatal("missing or reused nonce")
				}
				previous = nonce
				if kind == "fetch_error" {
					body := &inspectionFailedBody{}
					t.Cleanup(func() {
						if !body.closed {
							t.Fatal("unclosed response")
						}
					})
					return body, io.ErrUnexpectedEOF
				}
				if kind == "blocked_read" {
					reader, writer := io.Pipe()
					t.Cleanup(func() { writer.Close() })
					go func() { _, _ = writer.Write([]byte("{")); cancel() }()
					return reader, nil
				}
				if kind == "oversize" {
					return io.NopCloser(bytes.NewReader(make([]byte, hostruntime.DamageInspectionMaxBytes+1))), nil
				}
				if kind == "replay" && saved != nil {
					return io.NopCloser(bytes.NewReader(saved)), nil
				}
				now := time.Now().UTC()
				if kind == "expired" {
					now = now.Add(-time.Minute)
				}
				c := hostruntime.CheckpointDamageInspection{Fence: f, History: history, Policy: checkpoint.DefaultDamagePolicy(), Challenge: nonce, IssuedAt: now, ExpiresAt: now.Add(30 * time.Second)}
				g, e := signer.SignCheckpoint(executiongrant.CheckpointDamageEvidenceScope, c.SHA256(), node, gen, f.Command.OperationID, now, c.ExpiresAt)
				if e != nil {
					t.Fatal(e)
				}
				if kind == "bad_signature" {
					g.Signature = strings.Repeat("b", len(g.Signature))
				}
				raw, e := hostruntime.EncodeDamageInspection(c, g)
				if e != nil {
					t.Fatal(e)
				}
				switch kind {
				case "replay":
					saved = raw
				case "duplicate":
					raw = append([]byte(`{"version":1,`), raw[1:]...)
				case "nested_unknown":
					raw = bytes.Replace(raw, []byte(`"fence":{`), []byte(`"fence":{"extra":1,`), 1)
				case "count":
					raw = bytes.Replace(raw, []byte(`],"policy":`), []byte(`,{}],"policy":`), 1)
				case "trailing":
					raw = append(raw, ' ')
				case "canceled":
					cancel()
				}
				return io.NopCloser(bytes.NewReader(raw)), nil
			}
			if kind == "replay" {
				if _, _, err := hostruntime.RequestDamageInspectionForTest(ctx, signer.PublicKey(), node, gen, id, sha, fetch); err != nil || len(saved) == 0 {
					t.Fatal("initial exchange", err)
				}
				calls = 0
			}
			got, grant, e := hostruntime.RequestDamageInspectionForTest(ctx, signer.PublicKey(), node, gen, id, sha, fetch)
			if calls != 1 {
				t.Fatal("unexpected attempts", calls)
			}
			if kind == "valid" {
				if e != nil || len(got.History) != 64 || got.SHA256() != grant.Payload.CommandSHA256 {
					t.Fatal("full history", e)
				}
			} else if e == nil || got.History != nil || grant.Signature != "" {
				t.Fatal("accepted or partial response", kind, e)
			}
		})
	}
}

type inspectionFailedBody struct{ closed bool }

func (*inspectionFailedBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (b *inspectionFailedBody) Close() error           { b.closed = true; return nil }
