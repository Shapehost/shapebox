package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/fsidentity"
)

// Private offline comparison. Independently provision the key and prior
// prefix. The witness chooses its current complete ordered history for host,
// without seeing the local journals or any proposed prefix. Both callbacks
// must honor the deadline and the caller retains exclusive local custody.
type retainedWitness struct {
	key   ed25519.PublicKey
	fetch func(context.Context, Host, [32]byte) (body, signature []byte, err error)
}

// The signature covers this domain, the raw fixed-width challenge and the
// exact compact JSON of retainedStatement. Order is part of the statement.
const retainedWitnessDomain = "shapebox/teardown-retained-history/v1\x00"
const maxRetainedStatement = 32 << 10

type retainedStatement struct {
	Host Host
	Pins []retainedPin
}

func retainedWitnessHost(h Host) bool {
	mount, err := strconv.ParseUint(h.MountID, 10, 64)
	return err == nil && mount != 0 && strconv.FormatUint(mount, 10) == h.MountID &&
		hexDigest.MatchString(h.MachineIDHash) && fsidentity.ValidUUID(h.BootID) && fsidentity.ValidUUID(h.FilesystemUUID) &&
		h.DataDevice != 0 && h.DataInode != 0 && len(h.Hostname) <= 253 && decisionText.MatchString(h.Hostname) &&
		len(h.DataDir) <= 4096 && strings.HasPrefix(h.DataDir, "/var/lib/") && path.Clean(h.DataDir) == h.DataDir &&
		utf8.ValidString(h.DataDir) && strings.IndexFunc(h.DataDir, unicode.IsControl) < 0
}

func retainedWitnessPins(pins []retainedPin) bool {
	// Same history bound as retainedChainMatches. No unauthenticated
	// genesis, repeated teardown or reuse of a receipt for another plan.
	if len(pins) == 0 || len(pins) > 32 {
		return false
	}
	seen := map[string]bool{}
	for _, pin := range pins {
		for _, digest := range []string{pin.PlanSHA256, pin.ReceiptSHA256} {
			if !hexDigest.MatchString(digest) || seen[digest] {
				return false
			}
			seen[digest] = true
		}
	}
	return true
}

func retainedWitnessLive(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	until, ok := ctx.Deadline()
	return ok && time.Now().Before(until)
}

func (w retainedWitness) current(ctx context.Context, host Host) []retainedPin {
	return w.challenge(ctx, host, retainedWitnessDomain)
}

func (w retainedWitness) challenge(ctx context.Context, host Host, domain string) []retainedPin {
	var nonce [32]byte
	rand.Read(nonce[:])
	if !retainedWitnessLive(ctx) {
		return nil
	}
	body, sig, err := w.fetch(ctx, host, nonce)
	if err != nil || len(body) == 0 || len(body) > maxRetainedStatement || len(sig) != ed25519.SignatureSize || !retainedWitnessLive(ctx) {
		return nil
	}
	msg := append([]byte(domain), nonce[:]...)
	msg = append(msg, body...)
	if !ed25519.Verify(w.key, msg, sig) {
		return nil
	}
	// Decode the exact authenticated bytes, independent of fetch buffers.
	body = msg[len(domain)+len(nonce):]
	var s retainedStatement
	if json.Unmarshal(body, &s) != nil || s.Host != host || !retainedWitnessPins(s.Pins) {
		return nil
	}
	canonical, err := json.Marshal(s)
	if err != nil || !bytes.Equal(canonical, body) || !retainedWitnessLive(ctx) {
		return nil
	}
	return s.Pins
}

// verify brackets one read-only local comparison with fresh challenges.
// A match neither advances the retained prefix nor permits adoption. A
// witness serving stale storage at or above the prior prefix remains a
// separate trust risk, as do changes after the last authenticated reply.
func (w retainedWitness) verify(ctx context.Context, host Host, prior []retainedPin, review func(context.Context, Host, []retainedPin) bool) bool {
	if !retainedWitnessLive(ctx) || review == nil || w.fetch == nil || len(w.key) != ed25519.PublicKeySize ||
		[32]byte(w.key) == [32]byte{} || [32]byte(w.key) == [32]byte{1} || !retainedWitnessHost(host) || !retainedWitnessPins(prior) {
		return false
	}
	w.key = bytes.Clone(w.key)
	prior = slices.Clone(prior)
	first := w.current(ctx, host)
	if len(first) < len(prior) || !slices.Equal(first[:len(prior)], prior) || !retainedWitnessLive(ctx) {
		return false
	}
	local := slices.Clone(first)
	if !review(ctx, host, local) || !slices.Equal(local, first) || !retainedWitnessLive(ctx) {
		return false
	}
	return slices.Equal(first, w.current(ctx, host)) && retainedWitnessLive(ctx)
}
