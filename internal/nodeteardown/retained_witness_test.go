package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestRetainedWitness(t *testing.T) {
	host, pins, observed := retainedFixture(t, nil)
	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize))
	for _, tc := range []struct {
		name             string
		fetches, reviews int
		accept           bool
	}{
		{"stable extension", 2, 1, true},
		{"fully retained", 2, 1, true},
		{"reused input buffers", 2, 1, true},
		{"missing prefix", 0, 0, false},
		{"invalid prefix", 0, 0, false},
		{"wrong prefix", 1, 0, false},
		{"rollback", 1, 0, false},
		{"reordered", 1, 0, false},
		{"wrong host", 1, 0, false},
		{"wrong boot", 1, 0, false},
		{"substituted DATA", 1, 0, false},
		{"duplicate plan", 1, 0, false},
		{"duplicate receipt", 1, 0, false},
		{"malformed digest", 1, 0, false},
		{"empty head", 1, 0, false},
		{"too many pins", 1, 0, false},
		{"oversize", 1, 0, false},
		{"extra field", 1, 0, false},
		{"duplicate field", 1, 0, false},
		{"trailing newline", 1, 0, false},
		{"wrong domain", 1, 0, false},
		{"wrong key", 1, 0, false},
		{"short signature", 1, 0, false},
		{"fetch failed", 1, 0, false},
		{"cancelled", 0, 0, false},
		{"unbounded", 0, 0, false},
		{"cancel first", 1, 0, false},
		{"late first", 1, 0, false},
		{"local mismatch", 1, 1, false},
		{"mutated callback pins", 1, 1, false},
		{"cancel review", 1, 1, false},
		{"late review", 1, 1, false},
		{"cancel refresh", 2, 1, false},
		{"late refresh", 2, 1, false},
		{"refresh unavailable", 2, 1, false},
		{"replayed reply", 2, 1, false},
		{"rotated key", 2, 1, false},
		{"same length fork", 2, 1, false},
		{"advanced head", 2, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				base, cancel := context.WithCancel(t.Context())
				defer cancel()
				var ctx context.Context = witnessPendingCancellation{base, time.Now().Add(time.Second)}
				prior := slices.Clone(pins[:1])
				switch tc.name {
				case "fully retained", "rollback":
					prior = slices.Clone(pins)
				case "missing prefix":
					prior = nil
				case "invalid prefix":
					prior[0].PlanSHA256 = ""
				case "wrong prefix":
					prior[0].ReceiptSHA256 = pins[1].ReceiptSHA256
				case "cancelled":
					cancel()
				case "unbounded":
					ctx = context.Background()
				}
				var fetches, reviews int
				var previous [32]byte
				var previousBody, previousSig []byte
				w := retainedWitness{key: signer.Public().(ed25519.PublicKey)}
				w.fetch = func(c context.Context, h Host, nonce [32]byte) ([]byte, []byte, error) {
					if c != ctx || h != host || nonce == [32]byte{} || nonce == previous || fetches != reviews {
						t.Fatal("wrong challenge, scope or callback order")
					}
					fetches++
					previous = nonce
					s := retainedStatement{Host: h, Pins: slices.Clone(pins)}
					sign := signer
					// Define the test encoding independently of the verifier constant.
					domain := "shapebox/teardown-retained-history/v1\x00"
					switch tc.name {
					case "reused input buffers":
						clear(w.key)
						clear(prior)
						clear(previousBody)
						clear(previousSig)
					case "rollback":
						s.Pins = s.Pins[:1]
					case "reordered":
						slices.Reverse(s.Pins)
					case "wrong host":
						s.Host.Hostname += "-other"
					case "wrong boot":
						s.Host.BootID = h.FilesystemUUID
					case "substituted DATA":
						s.Host.DataInode++
					case "duplicate plan":
						s.Pins[1].PlanSHA256 = pins[0].PlanSHA256
					case "duplicate receipt":
						s.Pins[1].ReceiptSHA256 = pins[0].ReceiptSHA256
					case "malformed digest":
						s.Pins[1].PlanSHA256 = strings.Repeat("F", 64)
					case "empty head":
						s.Pins = nil
					case "too many pins":
						for i := 2; i < 33; i++ {
							s.Pins = append(s.Pins, retainedPin{fmt.Sprintf("%064x", i), fmt.Sprintf("%064x", 100+i)})
						}
					case "wrong domain":
						domain = "shapebox/teardown-assignment-head/v1\x00"
					case "wrong key":
						sign = other
					case "fetch failed":
						return nil, nil, errors.New("unavailable")
					case "cancel first":
						cancel()
					case "late first":
						time.Sleep(time.Second)
					}
					if fetches == 2 {
						switch tc.name {
						case "cancel refresh":
							cancel()
						case "late refresh":
							time.Sleep(time.Second)
						case "refresh unavailable":
							return nil, nil, errors.New("unavailable")
						case "replayed reply":
							return previousBody, previousSig, nil
						case "rotated key":
							sign = other
						case "same length fork":
							s.Pins[1].ReceiptSHA256 = strings.Repeat("f", 64)
						case "advanced head":
							s.Pins = append(s.Pins, retainedPin{strings.Repeat("e", 64), strings.Repeat("f", 64)})
						}
					}
					body, err := json.Marshal(s)
					if err != nil {
						t.Fatal(err)
					}
					switch tc.name {
					case "oversize":
						body = bytes.Repeat([]byte(" "), maxRetainedStatement+1)
					case "extra field":
						body = append([]byte(`{"extra":1,`), body[1:]...)
					case "duplicate field":
						body = append([]byte(`{"Pins":null,`), body[1:]...)
					case "trailing newline":
						body = append(body, '\n')
					}
					msg := append([]byte(domain), nonce[:]...)
					sig := ed25519.Sign(sign, append(msg, body...))
					if tc.name == "short signature" {
						sig = sig[:63]
					}
					previousBody, previousSig = body, sig
					return body, sig, nil
				}
				got := w.verify(ctx, host, prior, func(c context.Context, h Host, current []retainedPin) bool {
					reviews++
					if c != ctx || h != host || !slices.Equal(current, pins) || !retainedChainMatches(h, current, observed) {
						t.Fatal("review did not receive complete authenticated history")
					}
					switch tc.name {
					case "local mismatch":
						return false
					case "mutated callback pins":
						clear(current)
					case "cancel review":
						cancel()
					case "late review":
						time.Sleep(time.Second)
					}
					return true
				})
				if got != tc.accept || fetches != tc.fetches || reviews != tc.reviews {
					t.Fatalf("accepted=%v, fetches=%d, reviews=%d", got, fetches, reviews)
				}
			})
		})
	}
}

func TestRetainedWitnessInputs(t *testing.T) {
	h, pins, _ := retainedFixture(t, nil)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	w := retainedWitness{key: ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)}
	review := func(context.Context, Host, []retainedPin) bool {
		t.Fatal("unexpected review")
		return false
	}
	if w.verify(ctx, h, pins, review) {
		t.Fatal("missing source")
	}
	w.fetch = func(context.Context, Host, [32]byte) ([]byte, []byte, error) {
		t.Fatal("unexpected challenge")
		return nil, nil, nil
	}
	if w.verify(nil, h, pins, review) || w.verify(ctx, h, pins, nil) {
		t.Fatal("missing context or callback")
	}
	for _, change := range []func(*Host){
		func(h *Host) { h.BootID = "" },
		func(h *Host) { h.FilesystemUUID = "" },
		func(h *Host) { h.DataDir = "/var/lib/../etc" },
		func(h *Host) { h.DataDevice = 0 },
		func(h *Host) { h.DataInode = 0 },
		func(h *Host) { h.MountID = "09" },
		func(h *Host) { h.Hostname = "" },
		func(h *Host) { h.MachineIDHash = "invalid" },
	} {
		bad := h
		change(&bad)
		if w.verify(ctx, bad, pins, review) {
			t.Fatal("incomplete host")
		}
	}
	for _, key := range []ed25519.PublicKey{nil, {1}, make([]byte, 32), append([]byte{1}, make([]byte, 31)...)} {
		w.key = key
		if w.verify(ctx, h, pins, review) {
			t.Fatal("invalid key")
		}
	}
}
