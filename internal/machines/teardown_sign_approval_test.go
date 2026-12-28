package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func TestSignTeardownApproval(t *testing.T) {
	p := challengeAnchorFixture(t).Pins
	var keys [2]ed25519.PrivateKey
	for i := range keys {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		p.Keys[i], keys[i] = [32]byte(pub), priv
	}
	_, inventory, _ := pairedRecordFixture([]byte("export"))
	statement := func(t *testing.T, ordinary bool) []byte {
		t.Helper()
		review := teardownAssignmentReview{inventory: inventory}
		if ordinary {
			review.head = verifiedAssignmentHead{Anchor: p.Tip, AssignmentsSHA256: strings.Repeat("a", 64)}
		}
		raw, err := p.statement(review)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	pin := func(raw []byte) string {
		h := sha256.Sum256(raw)
		return hex.EncodeToString(h[:])
	}
	for _, name := range []string{"paired", "ordinary"} {
		t.Run(name, func(t *testing.T) {
			raw := statement(t, name == "ordinary")
			for i, actor := range []string{p.Scope.Actor, p.SecondAdmin} {
				calls := 0
				var returned []byte
				sig, err := SignTeardownApproval(t.Context(), raw, pin(raw), actor, p.Keys[i], func(ctx context.Context, body []byte) ([]byte, error) {
					calls++
					if ctx.Err() != nil || !bytes.Equal(body, raw) {
						t.Fatal("signer did not receive the reviewed statement")
					}
					returned = ed25519.Sign(keys[i], body)
					return returned, nil
				})
				clear(returned)
				if err != nil || calls != 1 || !ed25519.Verify(p.Keys[i][:], raw, sig) {
					t.Fatal("missing independent approval", i, err)
				}
			}
		})
	}
	for _, name := range []string{"nil_context", "canceled", "nil_signer", "wrong_pin", "uppercase_pin", "wrong_actor", "wrong_key", "wrong_slot",
		"wrong_domain", "trailing", "duplicate", "unknown", "invalid_installation", "shared_key", "bad_assignment", "missing_inventory", "missing_signature", "oversize"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			raw := statement(t, true)
			actor, key := p.Scope.Actor, p.Keys[0]
			sign := func(context.Context, []byte) ([]byte, error) {
				t.Fatal("invalid review reached signer")
				return nil, ErrUnauthorized
			}
			switch name {
			case "nil_context":
				ctx = nil
			case "canceled":
				cancel()
			case "nil_signer":
				sign = nil
			case "wrong_actor":
				actor = "other"
			case "wrong_key":
				key = p.Scope.Key
			case "wrong_slot":
				actor = p.SecondAdmin
			case "wrong_domain":
				raw[0] ^= 1
			case "trailing":
				raw = append(raw, '\n')
			case "duplicate":
				raw = bytes.Replace(raw, []byte(`"Pins":`), []byte(`"Pins":null,"Pins":`), 1)
			case "unknown":
				raw = bytes.Replace(raw, []byte(`"Pins":`), []byte(`"Extra":1,"Pins":`), 1)
			case "invalid_installation", "shared_key", "bad_assignment", "missing_inventory", "missing_signature", "oversize":
				var request teardownApprovalStatement
				if err := json.Unmarshal(raw[len(teardownExportDomain):], &request); err != nil {
					t.Fatal(err)
				}
				switch name {
				case "invalid_installation":
					request.Pins.Scope.Installation.Enrollment = [32]byte{}
				case "shared_key":
					request.Pins.Keys[1] = key
				case "bad_assignment":
					request.AssignmentsSHA256 = strings.Repeat("A", 64)
				case "missing_inventory":
					request.InventorySHA256 = [32]byte{}
				case "missing_signature":
					request.SignatureSHA256 = [32]byte{}
				case "oversize":
					request.Pins.Scope.Schema = strings.Repeat("s", 16<<10)
				}
				payload, err := json.Marshal(request)
				if err != nil {
					t.Fatal(err)
				}
				raw = append([]byte(teardownExportDomain), payload...)
			}
			// Give even malformed offers a matching digest to exercise parsing.
			reviewed := pin(raw)
			if name == "wrong_pin" {
				reviewed = pin(statement(t, false))
			}
			if name == "uppercase_pin" {
				reviewed = strings.ToUpper(reviewed)
			}
			if sig, err := SignTeardownApproval(ctx, raw, reviewed, actor, key, sign); err == nil || sig != nil {
				t.Fatal("released invalid approval")
			}
		})
	}
	for _, name := range []string{"sign_error", "late_cancel", "short_signature", "wrong_signature", "mutated_message"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			raw := statement(t, false)
			before := bytes.Clone(raw)
			calls := 0
			sig, err := SignTeardownApproval(ctx, raw, pin(raw), p.Scope.Actor, p.Keys[0], func(_ context.Context, body []byte) ([]byte, error) {
				calls++
				good := ed25519.Sign(keys[0], body)
				switch name {
				case "sign_error":
					return good, ErrConflict
				case "late_cancel":
					cancel()
				case "short_signature":
					return good[:63], nil
				case "wrong_signature":
					return ed25519.Sign(keys[1], body), nil
				case "mutated_message":
					body[0] ^= 1
				}
				return good, nil
			})
			if calls != 1 || err == nil || sig != nil || !bytes.Equal(raw, before) {
				t.Fatal("failed signer changed input, retried or returned material")
			}
		})
	}
}
