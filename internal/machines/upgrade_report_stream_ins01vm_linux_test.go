//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && !ins01rollback && !ins01interrupt

package machines

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Exercise the exchange only. The reader and PostgreSQL tests validate
// actual grant and receipt semantics and issue the authenticated result.
func TestINS01ReportStream(t *testing.T) {
	envelope, receipt := []byte("authorization"), []byte("receipt")
	pub := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	obs := UpgradeReportObservation{
		Node: strings.Repeat("a", 32), Fingerprint: strings.Repeat("b", 64), Generation: strings.Repeat("c", 64), FirstSequence: 7,
		Head:   UpgradeIssuerHead{InstallSHA256: strings.Repeat("d", 64), KeyID: executiongrant.KeyIDFor(pub), PublicKey: pub, HeadSHA256: strings.Repeat("e", 64), Sequence: 1, CanonicalBytes: 1024},
		Report: upgradegrant.Terminal{Authorization: upgradeHistoryHash(envelope), Plan: strings.Repeat("f", 64), Receipt: upgradeHistoryHash(receipt), Outcome: "completed"},
	}
	raw, err := json.Marshal(obs.Report)
	if err != nil || !obs.Valid() {
		t.Fatal("fixture")
	}
	// The authenticated body may differ byte-for-byte from a re-encoding.
	body := bytes.Replace(raw, []byte(":"), []byte(": "), 1)
	ack := upgradegrant.SettlementAck{Node: obs.Node, Report: obs.Report}
	for _, name := range []string{"exact", "changed-body", "wrong-digest", "wrong-receipt", "no-commit", "duplicate-commit", "lock-loss", "storage-refusal", "post-check", "wrong-ack"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			client, server := coldStreamPair(t)
			locked, lose := context.WithCancel(ctx)
			defer lose()
			var checked atomic.Bool
			inspect := func(step context.Context, b []byte, commit func(context.Context, string, []byte, []byte) error) error {
				if !bytes.Equal(b, body) {
					return ErrConflict
				}
				if name == "no-commit" {
					return nil
				}
				d, r := upgradeHistoryHash(b), receipt
				if name == "wrong-digest" {
					d = upgradeHistoryHash(raw)
				}
				if name == "wrong-receipt" {
					r = []byte("replacement")
				}
				if err := commit(locked, d, envelope, r); err != nil {
					// Suppressing a refusal must not release an acknowledgement.
					return nil
				}
				if name == "duplicate-commit" {
					_ = commit(step, d, envelope, r)
				}
				if name == "post-check" {
					return ErrConflict
				}
				checked.Store(true)
				return nil
			}
			type result struct {
				ack upgradegrant.SettlementAck
				err error
			}
			done := make(chan result, 1)
			go func() {
				got, err := SendINS01ReportInspection(ctx, client, obs, inspect)
				done <- result{got, err}
			}()
			s, err := ReceiveINS01ReportInspection(ctx, server)
			if err != nil || s.Observation() != obs {
				t.Fatal("registration", err)
			}
			if s.Finish(ctx, ack) == nil {
				t.Fatal("acknowledged before inspection")
			}
			input := body
			if name == "changed-body" {
				input = []byte("{}")
			}
			count := 0
			commit := func(step context.Context, d string, e, r []byte) error {
				count++
				if d != upgradeHistoryHash(body) || !bytes.Equal(e, envelope) || !bytes.Equal(r, receipt) {
					t.Error("wrong wire bytes")
					return ErrConflict
				}
				switch name {
				case "lock-loss":
					lose()
					<-step.Done()
					if !errors.Is(step.Err(), context.Canceled) || ctx.Err() != nil {
						t.Error("lock loss did not interrupt storage")
					}
					return step.Err()
				case "storage-refusal":
					return ErrConflict
				}
				return nil
			}
			err = s.Inspect(ctx, input, commit)
			if err == nil {
				if !checked.Load() || name != "exact" && name != "wrong-ack" {
					t.Fatal("accepted before post-check")
				}
				out := ack
				if name == "wrong-ack" {
					out.Node = strings.Repeat("b", 32)
				}
				err = s.Finish(ctx, out)
			}
			got := <-done
			if s.Inspect(ctx, body, commit) == nil || s.Finish(ctx, ack) == nil {
				t.Fatal("stream reused")
			}
			if ctx.Err() != nil {
				t.Fatal("timed out")
			}
			want := 1
			switch name {
			case "wrong-receipt", "wrong-digest", "no-commit", "changed-body":
				want = 0
			}
			if count != want {
				t.Fatalf("storage calls %d, want %d", count, want)
			}
			if name == "exact" {
				if err != nil || got.err != nil || got.ack != ack {
					t.Fatal("exchange", err, got.err)
				}
			} else if err == nil || got.err == nil || got.ack != (upgradegrant.SettlementAck{}) {
				t.Fatal("false acknowledgement")
			}
		})
	}
}

func TestINS01ReportStreamRegistration(t *testing.T) {
	for _, frame := range []string{"\x00\x00\x10\x01", "\x00\x00\x00\x02{}", "\x00\x00\x00\x07{", "\x00"} {
		a, b := coldStreamPair(t)
		if _, err := a.Write([]byte(frame)); err != nil {
			t.Fatal(err)
		}
		if err := a.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if s, err := ReceiveINS01ReportInspection(t.Context(), b); err == nil || s != nil {
			t.Fatal("accepted invalid registration")
		}
	}
}
