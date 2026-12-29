package cprecovery

import (
	"errors"
	"strings"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// Active-only exports retain their original format, including the original
// authenticated header bytes. An overlap always requires a v2 reader.
func (k KeyIdentity) hasVerification() bool {
	return k.VerificationIdentity != (VerificationIdentity{})
}
func (k KeyIdentity) bundleFormat() string {
	if k.hasVerification() {
		return "shapebox/control-plane-keys/v2"
	}
	return bundleFormat
}
func (k KeyIdentity) custodyFormat() string {
	if k.hasVerification() {
		return "shapebox/control-plane-custody-identity/v2"
	}
	return custodyIdentityFormat
}

// Target trust is provided separately from the active private material.
// Check before running restore tools, installing keys or changing a database.
func checkTargetVerification(mode string, cfg config.Config, source KeyIdentity) error {
	verify, err := readVerificationCAs(cfg)
	if err != nil {
		return err
	}
	if mode == ModeTakeover {
		v, err := verificationIdentity(source, verify, cfg.ExecutionRetiredPublicKeys)
		if err != nil || v != source.VerificationIdentity {
			return errors.New("takeover verification keys differ from backup")
		}
	} else {
		for _, key := range cfg.ExecutionRetiredPublicKeys {
			if excludesSPKI(source.ExcludedSignerSPKIs, executionSPKI(key)) {
				return errors.New("target lists a previously excluded execution signer")
			}
			if executiongrant.KeyIDFor(key) == "" || !source.distinctExecutionKey(key) {
				return errors.New("invalid fenced target execution history")
			}
		}
		for _, pem := range verify {
			if _, err := nodepki.ParseCA(pem); err != nil {
				return errors.New("invalid fenced target verification CA")
			}
			ca, err := loadedCA(pem)
			for _, key := range cfg.ExecutionRetiredPublicKeys {
				if !ca.distinctExecutionKey(key) {
					return errors.New("fenced target reuses authority key")
				}
			}
			if err != nil || ca.sharesKey(source) || !ca.acceptsExclusions(source.ExcludedSignerSPKIs) {
				return errors.New("fenced target cannot trust a source node CA")
			}
		}
	}
	return nil
}

// An overlap recorded at takeover pins both CA certificates. The active
// and verify-only roles can switch together during the normal cutover.
func (r Receipt) checkOverlap(active []byte, verify [][]byte) error {
	if r.Keys.VerifyCACertSHA256 == "" {
		return nil
	}
	if len(verify) != 1 {
		return errStartup
	}
	a, e1 := loadedCA(active)
	b, e2 := loadedCA(verify[0])
	if e1 != nil || e2 != nil {
		return errStartup
	}
	if b.NodeCACertSHA256 == r.Keys.NodeCACertSHA256 {
		a, b = b, a
	}
	if a.NodeCACertSHA256 != r.Keys.NodeCACertSHA256 || b.NodeCACertSHA256 != r.Keys.VerifyCACertSHA256 || b.NodeCASPKISHA256 != r.Keys.VerifyCASPKISHA256 {
		return errStartup
	}
	return nil
}

func (k KeyIdentity) recordedRetired(key string) bool {
	if key == "" {
		return false
	}
	for listed := range strings.SplitSeq(k.RetiredExecutionKeys, ",") {
		if key == listed {
			return true
		}
	}
	return false
}

// Compare public keys across roles when both canonical identities exist.
func (k KeyIdentity) usesCAForExecution(ca KeyIdentity) bool {
	if ca.NodeCASPKISHA256 == "" && ca.VerifyCASPKISHA256 == "" {
		return false
	}
	for key := range strings.SplitSeq(k.ExecutionSigningPublicKey+","+k.RetiredExecutionKeys, ",") {
		if executiongrant.KeyIDFor(key) != "" && !ca.distinctExecutionKey(key) {
			return true
		}
	}
	return false
}
