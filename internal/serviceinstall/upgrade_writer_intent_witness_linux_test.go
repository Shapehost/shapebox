package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"time"
)

func TestWriterIntentWitness(t *testing.T) {
	approved, review, _ := writerIntentFixture(t)
	pub, key, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	defer clear(key)
	other, secondKey, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	defer clear(secondKey)
	for _, tc := range []struct {
		name           string
		reads, reviews int
		accept         bool
	}{
		{"exact", 2, 1, true}, {"other publisher", 2, 1, true}, {"short forward", 2, 1, true},
		{"short key", 0, 0, false}, {"issuer", 0, 0, false}, {"inventory", 0, 0, false},
		{"publisher", 0, 0, false}, {"unused publisher", 0, 0, false},
		{"execution", 0, 0, false}, {"retired", 0, 0, false}, {"stale approval", 0, 0, false},
		{"wrong prior", 0, 0, false}, {"wrong head", 0, 0, false}, {"expired", 0, 0, false},
		{"short cleanup", 0, 0, false}, {"no deadline", 0, 0, false},
		{"lost", 0, 0, false}, {"canceled", 0, 0, false}, {"guard", 0, 0, false},
		{"wrong first", 1, 0, false}, {"changed key", 1, 0, false}, {"changed pins", 1, 0, false},
		{"changed original pin", 1, 0, false}, {"missing loss signal", 0, 0, false},
		{"blocked loss", 1, 0, false}, {"reject review", 1, 1, false}, {"cancel review", 1, 1, false},
		{"lost in review", 1, 1, false}, {"changed CA", 1, 1, false},
		{"replay", 2, 1, false}, {"wrong domain", 2, 1, false}, {"wrong first nonce", 2, 1, false},
		{"wrong second", 2, 1, false}, {"second key", 2, 1, false}, {"short signature", 2, 1, false},
		{"late loss", 2, 1, false}, {"blocked cancellation", 2, 1, false}, {"late guard", 2, 1, false},
		{"open error", 1, 0, false}, {"close error", 2, 1, false}, {"blocked review", 1, 1, false},
		{"late row change", 2, 1, false}, {"missing guard", 0, 0, false}, {"missing fetch", 0, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, in := approved, review.input.cloneTrust()
			w := writerIntentWitness{key: bytes.Clone(pub)}
			lost := make(chan struct{})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch tc.name {
			case "expired":
				a.forward = time.Now().UTC().Add(-time.Second)
			case "short forward":
				a.forward = time.Now().UTC().Add(5 * time.Second)
			}
			until := a.forward.Add(upgradeCleanupGrace)
			if tc.name == "short cleanup" {
				until = until.Add(-time.Nanosecond)
			}
			owner, stop := context.WithDeadline(t.Context(), until)
			defer stop()
			switch tc.name {
			case "short key":
				w.key = w.key[:31]
			case "issuer":
				w.key = in.witness.Key
			case "inventory":
				w.key = in.catalog.Witness
			case "publisher":
				w.key = in.catalog.Releases[a.source.ManifestSHA256].Key
			case "unused publisher", "other publisher":
				archive := upgradeReleaseArchive{Key: other}
				if tc.name == "unused publisher" {
					archive.Key = pub
				}
				in.catalog.Releases[hash([]byte("retained publisher"))] = archive
			case "execution", "retired":
				var trust runtimeTrustDocument
				journalOK(t, decode([]byte(in.catalog.Initial.RuntimeTrust), &trust))
				encoded := base64.RawURLEncoding.EncodeToString(pub)
				if tc.name == "execution" {
					trust.PublicKey = encoded
				} else {
					trust.RetiredPublicKeys = []string{encoded}
				}
				in.catalog.Initial.RuntimeTrust = string(upgradeJSON(t, trust))
			case "wrong prior":
				a.prior.SHA256 = hash([]byte("other prefix"))
			case "wrong head":
				a.head.SHA256 = hash([]byte("other head"))
			case "no deadline":
				owner = context.Background()
			case "missing loss signal":
				lost = nil
			case "lost":
				close(lost)
			case "canceled":
				cancel()
			}
			// Bind the approved digest to each synthetic trust configuration.
			// Even a matching approval cannot legitimize overlapping roles.
			a.trust = in.trustDigest(hash(in.ca))
			retained := a.commitment()
			if retained.digest == "" {
				t.Fatal("invalid fixture commitment")
			}
			if tc.name == "stale approval" {
				a.forward = a.forward.Add(-time.Second)
			}
			reads, reviews := 0, 0
			in.protected = func(step context.Context) error {
				if tc.name == "guard" || tc.name == "late guard" && reads == 2 {
					return ErrRecoveryRequired
				}
				return step.Err()
			}
			if tc.name == "missing guard" {
				in.protected = nil
			}
			var first [32]byte
			var original []byte
			w.fetch = func(step context.Context, q writerIntentChallenge) (writerIntentCommitment, []byte, error) {
				reads++
				end, ok := step.Deadline()
				if !ok || end.After(a.forward) || end.After(time.Now().Add(30*time.Second)) ||
					reads > 2 || reviews != reads-1 || q.previous != first || q.nonce == ([32]byte{}) || q.nonce == first {
					t.Fatal("invalid challenge order, nonce or deadline")
				}
				response, signer := retained, key
				msg := []byte("shapebox/upgrade-writer-intent-open/v1\x00")
				if reads == 1 {
					first = q.nonce
					switch tc.name {
					case "wrong first":
						response.digest = hash([]byte("other approval"))
					case "changed key":
						copy(w.key, other)
						signer = secondKey
					case "changed original pin":
						w.key[0] ^= 1
					case "changed pins":
						in.catalog.Witness[0] ^= 1
					case "blocked loss":
						close(lost)
					}
				} else {
					domain := "shapebox/upgrade-writer-intent-close/v1\x00"
					switch tc.name {
					case "replay":
						return response, original, nil
					case "wrong domain":
						domain = upgradeIssuerWitnessDomain
					case "wrong first nonce":
						first[0] ^= 1
					case "wrong second":
						response.digest = hash([]byte("different approval"))
					case "second key":
						signer = secondKey
					case "late row change":
						in.rows[len(in.rows)-1] += " "
					case "late loss":
						close(lost)
					case "blocked cancellation":
						stop()
					}
					msg = append([]byte(domain), first[:]...)
				}
				if tc.name == "blocked loss" || tc.name == "blocked cancellation" && reads == 2 {
					select {
					case <-step.Done():
					case <-time.After(time.Second):
						t.Fatal("blocked witness did not observe cancellation")
					}
				}
				msg = append(msg, q.nonce[:]...)
				sig := ed25519.Sign(signer, append(msg, response.digest...))
				if reads == 1 {
					original = sig
				} else if tc.name == "short signature" {
					sig = sig[1:]
				}
				// A valid-looking signature does not excuse a failed fetch.
				if tc.name == "open error" || tc.name == "close error" && reads == 2 {
					return response, sig, context.Canceled
				}
				return response, sig, nil
			}
			if tc.name == "missing fetch" {
				w.fetch = nil
			}
			err := w.check(ctx, owner, lost, retained, a, in, func(step context.Context) error {
				reviews++
				if reads != 1 || step.Err() != nil {
					t.Fatal("review outside live challenges")
				}
				switch tc.name {
				case "reject review":
					return ErrRecoveryRequired
				case "cancel review":
					cancel()
				case "lost in review":
					close(lost)
				case "blocked review":
					close(lost)
					select {
					case <-step.Done():
					case <-time.After(time.Second):
						t.Fatal("blocked review did not observe owner loss")
					}
				case "changed CA":
					in.ca[0] ^= 1
				}
				return nil
			})
			if reads != tc.reads || reviews != tc.reviews || tc.accept && err != nil || !tc.accept && err != ErrRecoveryRequired {
				t.Fatalf("reads=%d reviews=%d err=%v", reads, reviews, err)
			}
		})
	}
}
