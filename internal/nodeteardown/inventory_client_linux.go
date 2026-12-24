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

func (p *planner) withInitialClient(ctx context.Context, host Host, node string, review func(initialClientPin, func() bool) error) error {
	decode := func(raw, ca []byte, origin, serverHash string) (initialClientPin, bool) {
		cert, csr, ok := nodeclient.ReviewInitialIdentity(raw, ca, node, origin, serverHash)
		return initialClientPin{node, cert, csr}, ok
	}
	return withPinnedClient(p, ctx, host, node, decode, nil, review)
}

// A saved qualification requires independent signed helper provenance on
// every observation. An initial identity cannot stand in for it.
func (p *planner) withQualifiedClient(ctx context.Context, host Host, node, provenanceSHA256 string, verify func(context.Context, teardownproof.QualifiedClient) bool, review func(teardownproof.QualifiedClient, func() bool) error) error {
	if verify == nil {
		return errInventoryPreview
	}
	decode := func(raw, ca []byte, origin, serverHash string) (teardownproof.QualifiedClient, bool) {
		return nodeclient.ReviewQualifiedIdentity(raw, ca, node, origin, serverHash, provenanceSHA256)
	}
	return withPinnedClient(p, ctx, host, node, decode, verify, review)
}

// Hold the same identity and installation descriptors through the review.
// The independent verifier receives only public pins, after the temporary
// identity buffer has been cleared.
func withPinnedClient[T comparable](p *planner, ctx context.Context, host Host, node string, decode func([]byte, []byte, string, string) (T, bool), verify func(context.Context, T) bool, review func(T, func() bool) error) error {
	if p == nil || p.fs == nil || node == "" || decode == nil || review == nil || !checkpointLive(ctx) || !p.installationLockMatches(host) {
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
	read := func() (T, bool) {
		var zero T
		raw, err := identity.contents(ctx)
		if err != nil {
			return zero, false
		}
		defer clear(raw)
		return decode(raw, ca, cfg.ServerURL, p.ip.ServerCA.SHA256)
	}
	intact := func() bool {
		if !checkpointLive(ctx) || !p.installationLockMatches(host) || !identity.matches(ctx) {
			return false
		}
		for _, file := range files {
			if !file.matches(ctx) {
				return false
			}
		}
		return checkpointLive(ctx)
	}
	expected, ok := read()
	if !ok || !intact() || verify != nil && !verify(ctx, expected) || !intact() {
		return errInventoryPreview
	}
	current := func() bool {
		if !intact() {
			return false
		}
		for i, file := range files {
			contents, err := file.contents(ctx)
			if err != nil || !bytes.Equal(contents, inputs[i]) {
				return false
			}
		}
		// Verify provenance before the final certificate validity check so
		// time spent waiting for the verifier counts against the comparison.
		if verify != nil && !verify(ctx, expected) || !intact() {
			return false
		}
		got, valid := read()
		return valid && got == expected && intact()
	}
	if !current() || review(expected, current) != nil || !current() {
		return errInventoryPreview
	}

	return nil
}

// A genuine issuer response cannot excuse a change to the client during
// the round trip. This private comparison grants no apply authority.
func (p *planner) confirmEnrolledPairedPlan(ctx context.Context, host Host, installPath, recordPath string, recordPin [32]byte, original teardownproof.Installation, expected initialClientPin, refresh pairedInventoryRevalidation, current inventoryAuthority, fetch func(context.Context, [32]byte, teardownproof.PairedPlan) (teardownproof.PairedRevalidation, []byte, error)) error {
	if fetch == nil || refresh.qualified != nil || expected.NodeID != original.NodeID {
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
