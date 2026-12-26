package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"maps"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
)

// Provisioned independently of the writer. The caller retains the directory
// pins, endpoints and service guards for the full attempted upgrade.
type installerObservation struct {
	channels witnessChannels
	input    installedObservationInput
	protect  func(context.Context, bool) error
}

// Each reader can have its own paths and fetch functions. Both must trust
// the same keys, release identities and ordered issuer history.
func (in installedObservationInput) matchesInstaller(w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string) bool {
	other := in.catalog
	return in.stages == nil && upgradeID.MatchString(s.NodeID) && other.NodeID == s.NodeID &&
		w.Fetch != nil && in.witness.Fetch != nil && s.Fetch != nil && other.Fetch != nil &&
		s.firstReportSHA256 == "" && other.firstReportSHA256 == "" &&
		len(w.Key) == ed25519.PublicKeySize && slices.Equal(w.Key, in.witness.Key) && !slices.Equal(w.Key, s.Witness) &&
		s.boundedPins() && other.boundedPins() && slices.Equal(s.Witness, other.Witness) &&
		s.Initial == other.Initial && s.rollbackSource == other.rollbackSource && maps.Equal(s.modernSources, other.modernSources) &&
		maps.EqualFunc(s.Releases, other.Releases, func(a, b upgradeReleaseArchive) bool { return slices.Equal(a.Key, b.Key) }) &&
		prior == in.prior && len(rows) > 0 && len(rows) <= 1024 && slices.Equal(rows, in.rows)
}

func (setup installerObservation) bind(ctx context.Context, supervisor *upgradeSupervisor, reviewed string, next upgradeProposal, w upgradeIssuerWitness, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string) (*installedOperator, error) {
	in := setup.input
	if setup.protect == nil || in.protected == nil || setup.channels.plan != reviewed || setup.channels.node != s.NodeID ||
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
	in.stages, err = newInstalledStageObserver(in.state, reviewed, next.Observation, setup.protect, in.roots)
	if err != nil || !in.stages.acceptsProposal(next.Plan, s.NodeID, time.Now()) ||
		len(in.ca) == 0 || len(in.ca) > nodepki.MaxPEMBytes || hash(in.ca) != in.stages.evidence.Installed.NodeCA.SHA256 {
		return nil, ErrRecoveryRequired
	}
	return newInstalledOperator(ctx, setup.channels, in)
}
