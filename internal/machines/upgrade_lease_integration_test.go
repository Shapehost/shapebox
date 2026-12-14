//go:build integration

package machines

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

type fixtureGenesisLease struct {
	ctx           context.Context
	proof         upgradegrant.GenesisEvidence
	reads, closed int
	drift         bool
	onRead        func(int)
}

func (l *fixtureGenesisLease) Context() context.Context { return l.ctx }
func (l *fixtureGenesisLease) Close()                   { l.closed++ }
func (l *fixtureGenesisLease) Evidence() (upgradegrant.GenesisEvidence, bool) {
	l.reads++
	if l.onRead != nil {
		l.onRead(l.reads)
	}
	if l.drift && l.reads > 1 {
		l.proof.HeadSHA256 = ""
	}
	return l.proof, l.closed == 0 && l.ctx.Err() == nil
}
func fixtureGenesisProof(req upgradeIssueRequest, h upgradeAppendHead) upgradegrant.GenesisEvidence {
	now := time.Now().UTC().Add(-time.Second)
	return upgradegrant.GenesisEvidence{NodeID: req.NodeID, GenerationSHA256: req.GenerationSHA256, InstallReceiptSHA256: h.InstallSHA256, ExecutionPublicKey: h.PublicKey, KeyID: h.KeyID, HeadSHA256: h.HeadSHA256, ObservedAt: now, CheckedAt: now, CertificateExpires: now.Add(time.Hour)}
}
