package serviceinstall

import (
	"encoding/base64"
	"errors"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/nodeclient"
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
func readRuntimeTrust(pin Pin) ([]byte, error) {
	b, e := readPinned(pin, maxJSON)
	if e != nil {
		return nil, e
	}
	var t struct {
		NodeID    string `json:"node_id"`
		PublicKey string `json:"public_key"`
	}
	if decode(b, &t) != nil || t.NodeID == "" || len(t.NodeID) > 128 {
		return nil, errors.New("invalid runtime trust")
	}
	k, e := base64.RawURLEncoding.DecodeString(t.PublicKey)
	if e != nil || len(k) != 32 || base64.RawURLEncoding.EncodeToString(k) != t.PublicKey {
		return nil, errors.New("invalid runtime trust key")
	}
	return b, nil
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
	var t struct {
		NodeID    string `json:"node_id"`
		PublicKey string `json:"public_key"`
	}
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
