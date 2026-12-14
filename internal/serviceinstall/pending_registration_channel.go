//go:build linux || darwin

package serviceinstall

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"os"
)

// Private v2 channel rehearsal only. Supply the entire approval from
// independent provisioning, including both ordered DER leaf fingerprints.
// The installer still verifies the actual plan, configuration and attempt.
type registrationChannel struct {
	registration                 pendingRegistration
	senderSHA256, receiverSHA256 string
}

// Match release_n_ticket_channel.ChannelApproval.derive. The derived key
// authenticates the unchanged attempt header and credential together.
func (c registrationChannel) derive(key []byte) ([]byte, error) {
	if len(key) != 32 || c.senderSHA256 == c.receiverSHA256 {
		return nil, ErrRecoveryRequired
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("shapebox-enrollment-pending/2\x00"))
	for _, pin := range []string{c.registration.plan, c.senderSHA256, c.receiverSHA256} {
		if !validHash(pin) {
			return nil, ErrRecoveryRequired
		}
		raw, _ := hex.DecodeString(pin)
		mac.Write(raw)
	}
	return mac.Sum(nil), nil
}

// consume requires the locally provisioned key. Never accept a key from
// the TLS stream or retry under the unscoped pipe fixture protocol.
func (c registrationChannel) consume(ctx context.Context, p Plan, config, ticket, frame, key []byte, journal *os.Root, write func(inputFile) error) error {
	defer clear(key)
	scoped, err := c.derive(key)
	if err != nil {
		clear(ticket)
		clear(frame)
		return err
	}
	return c.registration.consume(ctx, p, config, ticket, frame, scoped, journal, write)
}
