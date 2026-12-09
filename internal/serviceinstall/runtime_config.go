package serviceinstall

import (
	"encoding/base64"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

func validateRuntimePlan(p Plan) error {
	r := p.Config.Runtime
	if r == nil {
		if p.RuntimeTrust != nil {
			return errors.New("unexpected runtime trust")
		}
		return nil
	}
	if !r.Capacity.Valid() || p.SmokeProfile == nil || p.RuntimeTrust == nil || p.RuntimeTrust.Path != r.TrustFile || !validHash(p.RuntimeTrust.SHA256) || !safePathText(r.TrustFile) {
		return errors.New("invalid runtime install binding")
	}
	if r.QualificationReserve != nil && !r.QualificationReserve.Valid() {
		return errors.New("invalid qualification reserve")
	}
	return nil
}
func validateRuntimeNode(p Plan, c nodeclient.Config) error {
	if c.PreviewRelay {
		if p.Config.Runtime == nil || p.SmokeProfile == nil || c.HelperSocket == "" || !c.LifecycleReconciliation || !c.RuntimeReconciliation {
			return errors.New("preview relay requires explicit runtime and reconciliation")
		}
		raw, err := readPinned(*p.SmokeProfile, maxJSON)
		if err != nil {
			return err
		}
		if err := validatePreviewProfile(raw); err != nil {
			return err
		}
	}
	if (c.DesktopRelay || c.FileStreamRelay) && p.Config.Runtime == nil {
		return errors.New("desktop/file-stream relay requires explicit runtime installation")
	}
	runtimeEnabled := c.RuntimeReconciliation || c.LifecycleReconciliation || c.ExecReconciliation || c.FileReconciliation || c.TerminalRelay || c.DesktopRelay || c.FileStreamRelay || c.PreviewRelay || c.PublicationReconciliation || c.AutoQualification
	if p.Config.ResourcePolicy != nil && runtimeEnabled && p.Config.Runtime == nil {
		return errors.New("memory policy requires explicit runtime capacity")
	}
	if p.Config.Runtime != nil && c.AutoQualification != (p.Config.Runtime.QualificationReserve != nil) {
		return errors.New("qualification reserve does not match node mode")
	}
	return nil
}

// runtimeTrustDocument mirrors localhelper.RuntimeTrust. Retired keys are
// verification-only predecessors with the CP's execution_retired_public_keys
// bounds: at most four, distinct, canonical Ed25519 public keys.
type runtimeTrustDocument struct {
	NodeID            string   `json:"node_id"`
	PublicKey         string   `json:"public_key"`
	RetiredPublicKeys []string `json:"retired_public_keys,omitempty"`
}

func readRuntimeTrust(pin Pin) ([]byte, error) {
	b, e := readPinned(pin, maxJSON)
	if e != nil {
		return nil, e
	}
	return b, validateRuntimeTrust(b)
}
func validateRuntimeTrust(b []byte) error {
	var t runtimeTrustDocument
	if decode(b, &t) != nil || t.NodeID == "" || len(t.NodeID) > 128 {
		return errors.New("invalid runtime trust")
	}
	if !canonicalTrustKey(t.PublicKey) {
		return errors.New("invalid runtime trust key")
	}
	if len(t.RetiredPublicKeys) > 4 {
		return errors.New("too many retired runtime trust keys")
	}
	seen := map[string]bool{t.PublicKey: true}
	for _, key := range t.RetiredPublicKeys {
		if !canonicalTrustKey(key) || seen[key] {
			return errors.New("invalid retired runtime trust key")
		}
		seen[key] = true
	}
	return nil
}
func canonicalTrustKey(key string) bool {
	k, e := base64.RawURLEncoding.DecodeString(key)
	return e == nil && len(k) == 32 && base64.RawURLEncoding.EncodeToString(k) == key
}

func runtimeTrustFile(b []byte) inputFile {
	return inputFile{configRoot + "/runtime-trust.json", b, 0600, false}
}

func validateRuntimeTrustNode(p Plan, c nodeclient.Config) error {
	if p.Config.Runtime == nil {
		return nil
	}
	if c.ExpectedNodeID == "" || p.RuntimeTrust == nil {
		return errors.New("runtime installation requires reserved node identity")
	}
	b, e := readRuntimeTrust(*p.RuntimeTrust)
	if e != nil {
		return e
	}
	return runtimeTrustMatchesExpected(b, c.ExpectedNodeID)
}
func runtimeTrustMatchesExpected(b []byte, expected string) error {
	var t runtimeTrustDocument
	if expected == "" || decode(b, &t) != nil || t.NodeID != expected {
		return errors.New("runtime trust differs from expected node identity")
	}
	return nil
}

func validatePreviewProfile(raw []byte) error {
	var profile hostruntime.Profile
	if decode(raw, &profile) != nil || len(profile.PreviewPorts) == 0 || len(profile.PreviewPorts) > 8 {
		return errors.New("preview relay requires declared ports")
	}
	for i, p := range profile.PreviewPorts {
		if p == 0 || (i > 0 && p <= profile.PreviewPorts[i-1]) {
			return errors.New("invalid preview port order")
		}
	}
	return nil
}
