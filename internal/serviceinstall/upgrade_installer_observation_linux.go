package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/nodepki"
)

// Provisioned independently of the writer. The caller retains the directory
// pins, endpoints and service guards for the full attempted upgrade.
type installerObservation struct {
	channels witnessChannels
	input    installedObservationInput
	protect  func(context.Context, bool) error
}

func (setup *installerObservation) matchesLaunch(reviewed, node string) bool {
	return setup != nil && setup.protect != nil && setup.input.protected != nil &&
		setup.channels.plan == reviewed && setup.channels.node == node && setup.channels.enrolled == setup.input.enrolled
}

// Each reader can have its own paths and fetch functions. Both must trust
// the same keys, release identities and ordered issuer history.
func (in installedObservationInput) matchesInstaller(w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string) bool {
	if in.stages != nil {
		return false
	}
	writer := installerHistoryDigest(w, s, prior, rows)
	return writer != "" && writer == installerHistoryDigest(in.witness, in.catalog, in.prior, in.rows)
}

// Hash only the public identities. Keep all file locations and fetch
// implementations local to each reader. JSON orders string map keys.
func installerHistoryDigest(w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string) string {
	if !upgradeID.MatchString(s.NodeID) || w.Fetch == nil || s.Fetch == nil || s.firstReportSHA256 != "" ||
		len(w.Key) != ed25519.PublicKeySize || slices.Equal(w.Key, s.Witness) || !s.boundedPins() ||
		len(rows) == 0 || len(rows) > 1024 || prior.Count < 0 || prior.Count > len(rows) || !validHash(prior.SHA256) {
		return ""
	}
	issuances := make([]string, len(rows))
	remaining := 16 << 20
	for i, row := range rows {
		if len(row) > remaining {
			return ""
		}
		remaining -= len(row)
		issuances[i] = hash([]byte(row))
	}
	keys := make(map[string]ed25519.PublicKey, len(s.Releases))
	for digest, archive := range s.Releases {
		if !validHash(digest) {
			return ""
		}
		keys[digest] = archive.Key
	}
	if legacy := s.rollbackSource; legacy != (legacyNodeSource{}) && (len(legacy.manifest) != 64 || len(legacy.agent) != 64 || !validHash(legacy.manifest) || !validHash(legacy.agent)) {
		return ""
	}
	init := s.Initial
	for _, v := range []string{init.Plan, init.Completion, init.RuntimeTrust, init.NodeConfig, init.HelperPreflight, init.Version, init.ManifestSHA256} {
		if len(v) > maxJSON || !utf8.ValidString(v) {
			return ""
		}
	}
	raw, err := json.Marshal([]any{"shapebox/observer-history/v1", s.NodeID, w.Key, s.Witness, init,
		s.rollbackSource.manifest, s.rollbackSource.agent, s.modernSources, keys, prior, issuances})
	if err != nil {
		return ""
	}
	return hash(raw)
}

func (in installedObservationInput) trustDigest(expectedCA string) string {
	if len(in.ca) == 0 || len(in.ca) > nodepki.MaxPEMBytes || hash(in.ca) != expectedCA || in.enrolled == ([32]byte{}) {
		return ""
	}
	history := installerHistoryDigest(in.witness, in.catalog, in.prior, in.rows)
	if history == "" {
		return ""
	}
	return hash(append([]byte("shapebox/observer-trust/v1\x00"+history+expectedCA), in.enrolled[:]...))
}

func (setup installerObservation) bind(ctx context.Context, supervisor *upgradeSupervisor, intact func(context.Context) error, reviewed string, next upgradeProposal, w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string) (*installedOperator, error) {
	in := setup.input
	if !setup.matchesLaunch(reviewed, s.NodeID) ||
		!in.matchesInstaller(w, s, prior, rows) || supervisor.check(ctx) != nil {
		return nil, ErrRecoveryRequired
	}
	protected := in.protected
	in.protected = func(step context.Context) error {
		if supervisor.check(step) != nil || protected(step) != nil || supervisor.check(step) != nil {
			return ErrRecoveryRequired
		}
		return nil
	}
	var err error
	in.stages, err = newInstalledStageObserver(in.state, reviewed, next.Observation, setup.protect, in.roots, in.catalog.Initial)
	if err != nil || !in.stages.acceptsProposal(next.Plan, s.NodeID, time.Now()) {
		return nil, ErrRecoveryRequired
	}
	return newInstalledOperator(ctx, setup.channels, in, intact)
}
