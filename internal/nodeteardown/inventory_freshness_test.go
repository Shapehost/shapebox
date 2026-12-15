package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/assignmenttest"
)

// A context timer can still be waiting for its cancellation callback to run
// when the review deadline has already passed.
type witnessPendingCancellation struct {
	context.Context
	deadline time.Time
}

func (w witnessPendingCancellation) Deadline() (time.Time, bool) { return w.deadline, true }

func TestInventoryWitnessSource(t *testing.T) {
	_, pin := assignmenttest.Mixed()
	key := func(n byte) ed25519.PrivateKey {
		return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize))
	}
	witness := key(1)
	public := witness.Public().(ed25519.PublicKey)
	encode := base64.RawURLEncoding.EncodeToString
	freshAuthority := func() inventoryAuthority {
		return inventoryAuthority{
			OrdinaryAssignments: pin, NodeID: pin.Anchor.NodeID, InstallPlanSHA256: pin.Anchor.InstallPlanSHA256,
			PlatformAdmin: true, PublicKey: key(2).Public().(ed25519.PublicKey),
			Qualification: inventoryQualification{strings.Repeat("a", 32), encode(key(3).Public().(ed25519.PublicKey))},
		}
	}
	for _, field := range []string{"witness", "inventory", "execution"} {
		t.Run("zero "+field, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			a := freshAuthority()
			w := inventoryWitness{key: bytes.Clone(public), fetch: func(context.Context, string, [32]byte) (teardownproof.AssignmentAnchor, []byte, error) {
				t.Fatal("challenged witness with missing key")
				return teardownproof.AssignmentAnchor{}, nil, errInventoryPreview
			}}
			switch field {
			case "witness":
				clear(w.key)
			case "inventory":
				clear(a.PublicKey)
			case "execution":
				a.Qualification.ExecutionPublicKey = encode(make([]byte, ed25519.PublicKeySize))
			}
			got, err := w.source(ctx, func(context.Context) (inventoryAuthority, error) {
				if field == "witness" {
					t.Fatal("observed authority with missing witness key")
				}
				return a, nil
			}, pin)()
			if err != errInventoryPreview || !reflect.DeepEqual(got, inventoryAuthority{}) {
				t.Fatal("accepted missing key")
			}
		})
	}
	for _, late := range []string{"authority", "witness"} {
		t.Run("deadline during "+late, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := witnessPendingCancellation{t.Context(), time.Now().Add(time.Second)}
				challenges := 0
				w := inventoryWitness{key: public}
				w.fetch = func(_ context.Context, _ string, nonce [32]byte) (teardownproof.AssignmentAnchor, []byte, error) {
					challenges++
					time.Sleep(time.Second)
					body, err := json.Marshal(pin.Anchor)
					msg := append([]byte("shapebox/teardown-assignment-head/v1\x00"), nonce[:]...)
					return pin.Anchor, ed25519.Sign(witness, append(msg, body...)), err
				}
				source := w.source(ctx, func(context.Context) (inventoryAuthority, error) {
					if late == "authority" {
						time.Sleep(time.Second)
					}
					return freshAuthority(), nil
				}, pin)
				got, err := source()
				if err != errInventoryPreview || !reflect.DeepEqual(got, inventoryAuthority{}) || (late == "authority" && challenges != 0) || (late == "witness" && challenges != 1) {
					t.Fatalf("late observation, err %v, challenges %d", err, challenges)
				}
			})
		})
	}
	for _, test := range []string{"stable", "replay", "advanced", "rollback", "replaced", "other installation", "other key", "missing signature", "fetch error", "cancel fetch", "cancel authority", "authority error", "digest", "missing head", "disabled", "execution key", "export key", "buffer reuse", "no deadline", "expired deadline"} {
		t.Run(test, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			if test == "no deadline" {
				ctx = context.Background()
			} else if test == "expired deadline" {
				ctx = witnessPendingCancellation{ctx, time.Unix(1, 0)}
			}
			authority := freshAuthority()
			original := bytes.Clone(authority.PublicKey)
			reads, challenges := 0, 0
			observe := func(c context.Context) (inventoryAuthority, error) {
				if c != ctx {
					t.Fatal("wrong context")
				}
				reads++
				if reads == 2 {
					switch test {
					case "cancel authority":
						cancel()
					case "authority error":
						return authority, errors.New("unavailable")
					case "digest":
						authority.OrdinaryAssignments.AssignmentsSHA256 = strings.Repeat("b", 64)
					case "missing head":
						authority.OrdinaryAssignments = teardownproof.AssignmentHead{}
					case "disabled":
						authority.Disabled = true
					case "execution key":
						authority.Qualification.ExecutionPublicKey = encode(public)
					case "export key":
						authority.PublicKey = public
					}
				}
				return authority, nil
			}
			var first [32]byte
			w := inventoryWitness{key: bytes.Clone(public)}
			w.fetch = func(c context.Context, node string, nonce [32]byte) (teardownproof.AssignmentAnchor, []byte, error) {
				if c != ctx || node != pin.Anchor.NodeID || nonce == first {
					t.Fatal("invalid challenge")
				}
				challenges++
				a, signer := pin.Anchor, witness
				if challenges == 1 {
					first = nonce
				} else {
					switch test {
					case "replay":
						nonce = first
					case "advanced":
						a.Seq++
					case "rollback":
						a.Seq--
					case "replaced":
						a.Hash[1] ^= 1
					case "other installation":
						a.InstallPlanSHA256 = strings.Repeat("f", 64)
					case "other key":
						signer = key(4)
					case "missing signature":
						return a, nil, nil
					case "fetch error":
						return a, nil, errors.New("unavailable")
					case "cancel fetch":
						cancel()
					case "buffer reuse":
						clear(authority.PublicKey)
					}
				}
				body, err := json.Marshal(a)
				if err != nil {
					t.Fatal(err)
				}
				msg := append([]byte("shapebox/teardown-assignment-head/v1\x00"), nonce[:]...)
				return a, ed25519.Sign(signer, append(msg, body...)), nil
			}
			source := w.source(ctx, observe, pin)
			clear(w.key)
			bounded := test != "no deadline" && test != "expired deadline"
			if bounded {
				if firstRead, err := source(); err != nil || !reflect.DeepEqual(firstRead, authority) || challenges != 1 {
					t.Fatal("first observation", err)
				}
			}
			got, err := source()
			if test == "stable" || test == "buffer reuse" {
				if err != nil || reads != 2 || challenges != 2 || !bytes.Equal(got.PublicKey, original) || got.OrdinaryAssignments != pin {
					t.Fatal("refresh", err)
				}
			} else if err != errInventoryPreview || !reflect.DeepEqual(got, inventoryAuthority{}) {
				t.Fatal("wanted refusal without authority")
			}
			if !bounded && (reads != 0 || challenges != 0) {
				t.Fatal("read outside review window")
			}
		})
	}
}
