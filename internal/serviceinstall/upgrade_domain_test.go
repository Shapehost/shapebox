package serviceinstall

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/revs3frozen"
)

// TestUpgradeDomainSeparation complements the issuer's signature-swap test.
// Keep the signed payload fixed when changing domains. Also try an upgrade
// scope with a correct execution signature, so signature failure cannot mask
// an accidental expansion of the helper's allowlist.
func TestUpgradeDomainSeparation(t *testing.T) {
	f := newUpgradeFixture(t)
	f.a.ExpiresAt = f.now.Add(time.Minute) // valid in either lifetime window
	public := base64.RawURLEncoding.EncodeToString(f.key.Public().(ed25519.PublicKey))
	const executionDomain = "agents-cloud/execution-grant/v1\x00"
	sign := func(scope, domain string) executiongrant.Grant {
		payload := executiongrant.Payload{
			Version: 1, Scope: scope, KeyID: f.a.KeyID, CommandSHA256: f.a.ManifestSHA256,
			NodeID: f.a.NodeID, NodeGenerationSHA256: f.a.GenerationSHA256,
			OperationID: f.a.ID, IssuedAt: f.a.IssuedAt, ExpiresAt: f.a.ExpiresAt,
		}
		sig := ed25519.Sign(f.key, append([]byte(domain), upgradeJSON(t, payload)...))
		return executiongrant.Grant{Payload: payload, Signature: base64.RawURLEncoding.EncodeToString(sig)}
	}

	grant := sign(executiongrant.Scope, executionDomain)
	grantRaw := upgradeJSON(t, grant)
	authRaw := f.sign(t)
	var control executiongrant.Grant
	if err := revs3frozen.Decode(grantRaw, &control); err != nil || executiongrant.Verify(public, control, f.now) != nil {
		t.Fatalf("execution control failed: %v", err)
	}
	if _, err := verifyUpgradeAuthorization(authRaw, f.e.RuntimeTrust, f.a.NodeID, f.now); err != nil {
		t.Fatal("upgrade control failed", err)
	}
	if _, err := verifyUpgradeAuthorization(grantRaw, f.e.RuntimeTrust, f.a.NodeID, f.now); !errors.Is(err, errUpgradeAuthority) {
		t.Fatal("execution wire accepted as upgrade", err)
	}

	// REV_S3 freezes its strict decoder but does not embed an execution
	// grant type. Exercise the wire boundary and the verifier separately,
	// including the projection a permissive JSON reader would produce.
	if err := revs3frozen.Decode(authRaw, new(executiongrant.Grant)); err == nil {
		t.Fatal("strict execution reader accepted upgrade wire")
	}
	var projected executiongrant.Grant
	if err := json.Unmarshal(authRaw, &projected); err != nil {
		t.Fatal(err)
	}
	for name, g := range map[string]executiongrant.Grant{
		"projected upgrade": projected,
		"upgrade domain":    sign(executiongrant.Scope, upgradeAuthorizationDomain),
		"upgrade scope":     sign("linux_node_service_upgrade", executionDomain),
	} {
		t.Run(name, func(t *testing.T) {
			if err := executiongrant.Verify(public, g, f.now); !errors.Is(err, executiongrant.ErrInvalid) {
				t.Fatal("execution verifier accepted upgrade", err)
			}
		})
	}
}
