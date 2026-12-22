package nodeteardown

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Public fingerprints only. The supervisor must reconcile these with the
// original consumed ticket independently of the local state directory.
type initialClientPin struct {
	NodeID           string
	Certificate, CSR [32]byte
}

// Keep the original credentials and config descriptors for the whole
// comparison. Only initial enrollment is supported. A later rotation or
// a missing protected source needs its own review.
func (p *planner) withInitialClient(ctx context.Context, host Host, node string, review func(initialClientPin, func() bool) error) error {
	if p == nil || p.fs == nil || node == "" || review == nil || !checkpointLive(ctx) || !p.installationLockMatches(host) {
		return errInventoryPreview
	}
	const config = serviceinstall.TeardownConfigRoot
	const installed = config + "/node.json"
	var files [4]*inventoryInputFile
	var inputs [4][]byte
	for i, path := range [...]string{p.ip.NodeConfig.Path, installed, config + "/node-ca.pem", config + "/server-ca.pem"} {
		f, err := pinInventoryInput(ctx, p.fs, path, maxConfigFile)
		if err != nil {
			return errInventoryPreview
		}
		defer f.close()
		files[i] = f
		inputs[i], err = f.contents(ctx)
		if err != nil {
			return errInventoryPreview
		}
	}
	source, ca := inputs[0], inputs[2]
	derived, err := serviceinstall.DeriveTeardownFile(p.ip, installed, source)
	var cfg nodeclient.Config
	if err != nil || !bytes.Equal(derived, inputs[1]) || json.Unmarshal(source, &cfg) != nil || cfg.ExpectedNodeID != node ||
		cfg.ServerCAFile != p.ip.ServerCA.Path || cfg.NodeCAFile != p.ip.NodeCA.Path ||
		FileSHA256(ca) != p.ip.NodeCA.SHA256 || FileSHA256(inputs[3]) != p.ip.ServerCA.SHA256 {
		return errInventoryPreview
	}
	identity, err := pinServiceIdentity(ctx, p.fs, p.layout, host)
	if err != nil {
		return errInventoryPreview
	}
	defer identity.close()
	read := func() (initialClientPin, bool) {
		raw, err := identity.contents(ctx)
		if err != nil {
			return initialClientPin{}, false
		}
		defer clear(raw)
		cert, csr, ok := nodeclient.ReviewInitialIdentity(raw, ca, node, cfg.ServerURL, p.ip.ServerCA.SHA256)
		return initialClientPin{node, cert, csr}, ok
	}
	expected, ok := read()
	if !ok {
		return errInventoryPreview
	}
	current := func() bool {
		for i, file := range files {
			contents, err := file.contents(ctx)
			if err != nil || !bytes.Equal(contents, inputs[i]) {
				return false
			}
		}
		// Recheck certificate validity after each potentially slow response.
		got, valid := read()
		return valid && got == expected && identity.matches(ctx) && p.installationLockMatches(host) && checkpointLive(ctx)
	}
	if !current() || review(expected, current) != nil || !current() {
		return errInventoryPreview
	}
	return nil
}

// A genuine issuer response cannot excuse a change to the client during
// the round trip. This private comparison grants no apply authority.
func (p *planner) confirmEnrolledPairedPlan(ctx context.Context, host Host, installPath, recordPath string, recordPin [32]byte, original teardownproof.Installation, expected initialClientPin, refresh pairedInventoryRevalidation, current inventoryAuthority, fetch func(context.Context, [32]byte, teardownproof.PairedPlan) (teardownproof.PairedRevalidation, []byte, error)) error {
	if fetch == nil || expected.NodeID != original.NodeID {
		return errInventoryPreview
	}
	return p.withInitialClient(ctx, host, original.NodeID, func(got initialClientPin, stable func() bool) error {
		if got != expected {
			return errInventoryPreview
		}
		checked := func(step context.Context, nonce [32]byte, binding teardownproof.PairedPlan) (teardownproof.PairedRevalidation, []byte, error) {
			if !checkpointLive(step) || !stable() {
				return teardownproof.PairedRevalidation{}, nil, errInventoryPreview
			}
			observation, sig, err := fetch(step, nonce, binding)
			if err != nil || !checkpointLive(step) || !stable() {
				return teardownproof.PairedRevalidation{}, nil, errInventoryPreview
			}
			return observation, sig, nil
		}
		return p.confirmPairedPlan(ctx, host, installPath, recordPath, recordPin, original, refresh, current, checked)
	})
}
