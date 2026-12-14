package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func retainedOriginalFixture(t *testing.T, s retainedOriginalStatement, signer ed25519.PrivateKey) retainedOriginalProof {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	msg := append([]byte("shapebox/teardown-original-verification/v1\x00"), raw...)
	return retainedOriginalProof{Body: raw, Signature: ed25519.Sign(signer, msg)}
}

// Sign only a separately read, committed test head. Production still needs
// independent publisher custody and an authenticated append protocol.
func retainedPublisherFixture(read func(context.Context, Host) ([]retainedPin, error)) retainedWitness {
	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, ed25519.SeedSize))
	return retainedWitness{key: signer.Public().(ed25519.PublicKey), fetch: func(ctx context.Context, host Host, nonce [32]byte) ([]byte, []byte, error) {
		pins, err := read(ctx, host)
		if err != nil {
			return nil, nil, err
		}
		body, err := json.Marshal(retainedStatement{Host: host, Pins: pins})
		if err != nil {
			return nil, nil, err
		}
		msg := append([]byte("shapebox/teardown-published-head/v1\x00"), nonce[:]...)
		return body, ed25519.Sign(signer, append(msg, body...)), nil
	}}
}

func TestRetainedWitnessResponder(t *testing.T) {
	witness := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	verifier := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	for _, tc := range []struct {
		name                     string
		observations, signatures int
	}{
		{"round trip", 4, 2},
		{"reused buffers", 4, 2},
		{"wrong host", 0, 0},
		{"zero challenge", 0, 0},
		{"unbounded", 0, 0},
		{"cancelled", 0, 0},
		{"missing prefix", 0, 0},
		{"missing head reader", 0, 0},
		{"missing publisher key", 0, 0},
		{"publisher is verifier", 0, 0},
		{"publisher is witness", 0, 0},
		{"publisher wrong signature", 0, 0},
		{"publisher wrong domain", 0, 0},
		{"publisher changed scope", 0, 0},
		{"publisher noncanonical", 0, 0},
		{"publisher replay on final read", 2, 1},
		{"publisher key changed after signing", 1, 1},
		{"head unavailable", 0, 0},
		{"head expired", 0, 0},
		{"stale source", 1, 0},
		{"head advanced during verification", 1, 0},
		{"head advanced after signing", 2, 1},
		{"head advanced during refresh", 2, 1},
		{"head unavailable after refresh", 2, 1},
		{"head expired after refresh", 2, 1},
		{"head buffer changed after refresh", 2, 1},
		{"head lost after signing", 1, 1},
		{"shared keys", 0, 0},
		{"missing verifier", 0, 0},
		{"wrong prior", 1, 0},
		{"uncertain append", 1, 0},
		{"missing original", 1, 0},
		{"reordered original", 1, 0},
		{"wrong verifier", 1, 0},
		{"failed original", 1, 0},
		{"partial original", 1, 0},
		{"problem reported", 1, 0},
		{"unknown problems", 1, 0},
		{"different install", 1, 0},
		{"different node", 1, 0},
		{"different host", 1, 0},
		{"missing predecessor", 1, 0},
		{"substituted receipt", 1, 0},
		{"noncanonical proof", 1, 0},
		{"oversize proof", 1, 0},
		{"changed archive", 1, 0},
		{"late observation", 1, 0},
		{"late signer", 1, 1},
		{"wrong signer", 1, 1},
		{"changed message", 1, 1},
		{"signer failed", 1, 1},
		{"lost source", 2, 1},
		{"late refresh", 2, 1},
		{"cancel refresh", 2, 1},
		{"invalid refreshed proof", 2, 1},
		{"changed committed history", 2, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				base, cancel := context.WithCancel(t.Context())
				defer cancel()
				var ctx context.Context = witnessPendingCancellation{base, time.Now().Add(time.Second)}
				host, pins, observation := retainedFixture(t, nil)
				snapshot := retainedWitnessSnapshot{Committed: true, Pins: pins, History: observation}
				for i, j := range observation.Journals {
					r, err := DecodeReceipt(j.Receipt)
					if err != nil {
						t.Fatal(err)
					}
					s := retainedOriginalStatement{
						Host: host, NodeID: r.CP.NodeID, InstallPlanSHA256: r.Install.PlanDigest, Prefix: slices.Clone(pins[:i+1]),
						Report: VerifyReport{Status: StatusVerified, Checked: 11, Problems: []string{}},
					}
					signer := verifier
					if i == 1 {
						switch tc.name {
						case "wrong verifier":
							signer = witness
						case "failed original":
							s.Report.Status = "failed"
						case "partial original":
							s.Report.Checked--
						case "problem reported":
							s.Report.Problems = []string{"runtime_directory_present"}
						case "unknown problems":
							s.Report.Problems = nil
						case "different install":
							s.InstallPlanSHA256 = pins[0].PlanSHA256
						case "different node":
							s.NodeID = "node-1"
						case "different host":
							s.Host.DataInode++
						case "missing predecessor":
							s.Prefix = s.Prefix[1:]
						case "substituted receipt":
							s.Prefix[1].ReceiptSHA256 = pins[0].ReceiptSHA256
						}
					}
					snapshot.Originals = append(snapshot.Originals, retainedOriginalFixture(t, s, signer))
				}
				w := retainedWitnessResponder{
					host: host, prior: slices.Clone(pins[:1]),
					key: [32]byte(witness.Public().(ed25519.PublicKey)), verifier: [32]byte(verifier.Public().(ed25519.PublicKey)),
				}
				advanceAt := map[string]int{
					"stale source":                      1,
					"head advanced during verification": 2,
					"head advanced after signing":       3,
					"head advanced during refresh":      4,
				}[tc.name]
				heads := 0
				w.publisher = retainedPublisherFixture(func(c context.Context, h Host) ([]retainedPin, error) {
					if c != ctx || h != host {
						t.Fatal("lost head scope")
					}
					heads++
					switch tc.name {
					case "head unavailable":
						return pins, context.Canceled
					case "head expired":
						time.Sleep(time.Second)
					case "head expired after refresh":
						if heads == 4 {
							time.Sleep(time.Second)
						}
					case "head unavailable after refresh":
						if heads == 4 {
							return pins, context.Canceled
						}
					case "head lost after signing":
						if heads == 3 {
							return nil, context.Canceled
						}
					case "head buffer changed after refresh":
						if heads == 4 {
							pins[1].ReceiptSHA256 = strings.Repeat("a", 64)
						}
					}
					if heads == advanceAt {
						return append(slices.Clone(pins), retainedPin{strings.Repeat("a", 64), strings.Repeat("b", 64)}), nil
					}
					return pins, nil
				})
				fetch := w.publisher.fetch
				seen := map[[32]byte]bool{}
				var firstBody, firstSignature []byte
				w.publisher.fetch = func(c context.Context, h Host, n [32]byte) ([]byte, []byte, error) {
					if n == [32]byte{} || seen[n] {
						t.Fatal("missing or reused publisher challenge")
					}
					seen[n] = true
					if tc.name == "publisher is verifier" || tc.name == "publisher is witness" || tc.name == "missing publisher key" {
						t.Fatal("contacted publisher before verifying key separation")
					}
					body, sig, err := fetch(c, h, n)
					if err != nil {
						return body, sig, err
					}
					if heads == 1 {
						firstBody, firstSignature = body, sig
					}
					switch tc.name {
					case "publisher wrong signature":
						sig[0] ^= 1
					case "publisher wrong domain", "publisher noncanonical", "publisher changed scope":
						signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, ed25519.SeedSize))
						domain := retainedPublisherDomain
						switch tc.name {
						case "publisher wrong domain":
							domain = retainedWitnessDomain
						case "publisher noncanonical":
							body = append(body, '\n')
						case "publisher changed scope":
							h.DataInode++
							body, err = json.Marshal(retainedStatement{Host: h, Pins: pins})
							if err != nil {
								t.Fatal(err)
							}
						}
						msg := append([]byte(domain), n[:]...)
						sig = ed25519.Sign(signer, append(msg, body...))
					case "publisher replay on final read":
						if heads == 4 {
							return firstBody, firstSignature, nil
						}
					case "publisher key changed after signing":
						if heads == 3 {
							copy(w.publisher.key, w.key[:])
							msg := append([]byte(retainedPublisherDomain), n[:]...)
							sig = ed25519.Sign(witness, append(msg, body...))
						}
					}
					return body, sig, nil
				}
				request, nonce := host, [32]byte{42}
				switch tc.name {
				case "wrong host":
					request.Hostname += "-other"
				case "zero challenge":
					nonce = [32]byte{}
				case "unbounded":
					ctx = context.Background()
				case "cancelled":
					cancel()
				case "missing publisher key":
					w.publisher.key = nil
				case "publisher is verifier":
					w.publisher.key = w.verifier[:]
				case "publisher is witness":
					w.publisher.key = w.key[:]
				case "missing head reader":
					w.publisher.fetch = nil
				case "missing prefix":
					w.prior = nil
				case "wrong prior":
					w.prior[0] = pins[1]
				case "shared keys":
					w.verifier = w.key
				case "missing verifier":
					w.verifier = [32]byte{}
				case "uncertain append":
					snapshot.Committed = false
				case "missing original":
					snapshot.Originals = snapshot.Originals[:1]
				case "reordered original":
					slices.Reverse(snapshot.Originals)
				case "noncanonical proof":
					p := &snapshot.Originals[0]
					p.Body = append(p.Body, '\n')
					p.Signature = ed25519.Sign(verifier, append([]byte(retainedOriginalDomain), p.Body...))
				case "oversize proof":
					snapshot.Originals[0].Body = make([]byte, maxRetainedStatement+1)
				case "changed archive":
					snapshot.History.Anchors[0].Inode++
				}
				observations, signatures := 0, 0
				var previousSig []byte
				w.observe = func(c context.Context) (retainedWitnessSnapshot, error) {
					if c != ctx {
						t.Fatal("lost deadline")
					}
					observations++
					if tc.name == "late observation" {
						time.Sleep(time.Second)
					}
					if observations == 2 {
						switch tc.name {
						case "lost source":
							return snapshot, context.Canceled
						case "cancel refresh":
							cancel()
						case "late refresh":
							time.Sleep(time.Second)
						case "invalid refreshed proof":
							clear(snapshot.Originals[0].Signature)
						case "changed committed history":
							// A valid shorter snapshot still includes the entire
							// trusted prefix, but differs from the signed history.
							snapshot.Pins = pins[:1]
							snapshot.Originals = snapshot.Originals[:1]
							snapshot.History.Journals = observation.Journals[:1]
							snapshot.History.Anchors = observation.Anchors[:4]
							r, err := DecodeReceipt(observation.Journals[1].Receipt)
							if err != nil {
								t.Fatal(err)
							}
							for _, a := range r.Archived {
								delete(snapshot.History.Targets, a.To)
							}
							if !retainedChainMatches(host, snapshot.Pins, snapshot.History) {
								t.Fatal("invalid shorter projection")
							}
						}
					}
					if tc.name == "reused buffers" {
						clear(previousSig)
					}
					return snapshot, nil
				}
				w.sign = func(c context.Context, message []byte) ([]byte, error) {
					signatures++
					if c != ctx || observations != 2*signatures-1 {
						t.Fatal("signing before independent read")
					}
					switch tc.name {
					case "wrong signer":
						return ed25519.Sign(verifier, message), nil
					case "late signer":
						time.Sleep(time.Second)
					case "changed message":
						message[0] ^= 1
					case "signer failed":
						return ed25519.Sign(witness, message), context.Canceled
					}
					previousSig = ed25519.Sign(witness, message)
					return previousSig, nil
				}
				if tc.name == "round trip" || tc.name == "reused buffers" {
					client := retainedWitness{key: witness.Public().(ed25519.PublicKey), fetch: w.reply}
					if !client.verify(ctx, host, pins[:1], func(c context.Context, h Host, current []retainedPin) bool {
						return c == ctx && h == host && observations == 2 && signatures == 1 && retainedChainMatches(h, current, observation)
					}) {
						t.Fatal("verified history refused")
					}
					if heads != 8 {
						t.Fatalf("head reads = %d", heads)
					}
				} else if body, sig, err := w.reply(ctx, request, nonce); err != errRetainedWitness || body != nil || sig != nil {
					t.Fatal("returned unverified history or signature")
				}
				if observations != tc.observations || signatures != tc.signatures {
					t.Fatalf("observations=%d signatures=%d", observations, signatures)
				}
			})
		})
	}
}
