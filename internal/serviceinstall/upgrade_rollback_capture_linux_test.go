package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"os"
	"strings"
	"testing"
)

// Exercise the actual published journal under its original lock. Only the
// predecessor is empty. The signer and fresh reader both scan the full DATA
// directory and must agree about the single consumed authorization.
func testCapturedRollback(t *testing.T, data *os.File, f *upgradeFixture, catalog map[string]upgradeReleaseArchive, evidence rollbackWitnessEvidence) {
	t.Helper()
	ctx := t.Context()
	witness, key, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	issuer, issuerKey, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	s := upgradeCurrentSource{
		NodeID: f.e.NodeID, Initial: f.initial, Witness: witness, Releases: catalog,
		rollbackSource: legacyNodeSource{f.initial.ManifestSHA256, f.e.Installed.Agent.SHA256},
	}
	install := f.b.FromReceiptSHA256
	initial := upgradeSnapshot{1, s.NodeID, hash(installIntentBytes(f.e.Installed)), install, install}
	retained := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, initial)), Proofs: []string{}}
	prior := fixtureCurrentResponder(s, key, &retained, func(_ upgradeSnapshot, _ verifyUpgradeRecords) (upgradeConsumption, error) {
		return upgradeConsumption{}, nil
	})
	prior.issuer = issuer
	s.Fetch = prior.reply
	if used, err := s.readJournal(ctx, data); err != ErrRecoveryRequired || used != nil {
		t.Fatal("predecessor authorized the published rollback")
	}

	prefix := initialUpgradeIssuerHead(s.NodeID, install)
	row := string(upgradeJSON(t, upgradeIssuerEntry{1, prefix.SHA256, strings.Repeat("c", 32), hash([]byte("request")), f.sign(t)}))
	signer := rollbackSnapshotSigner{
		prior: prior, scan: upgradeJournalScanner(data), issuerPrefix: prefix, rows: []string{row},
		observe: func(context.Context) (rollbackWitnessEvidence, error) { return evidence, nil },
		fetchIssuer: func(_ context.Context, node, installation string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
			head := upgradeIssuerHead{1, hash([]byte(row))}
			statement := upgradeIssuerStatement{node, installation, hash([]byte(f.initial.RuntimeTrust)), head.Count, head.SHA256}
			msg := append([]byte(upgradeIssuerWitnessDomain), nonce[:]...)
			return head, ed25519.Sign(issuerKey, append(msg, upgradeJSON(t, statement)...)), nil
		},
	}
	next := initial
	next.HeadSHA256 = hash([]byte(evidence.receipt))
	proposal := rollbackSnapshotProposal{previous: retained.digest(), snapshot: next, proofs: []string{evidence.historical}}
	signed, err := signer.signRollback(ctx, proposal)
	journalOK(t, err)
	if retained.digest() != proposal.previous || signed.Envelope != string(signUpgradeSnapshot(t, key, next)) {
		t.Fatal("signing changed the predecessor or signed the wrong receipt")
	}
	// Exercise the separate digest store and close every writer handle
	// before permitting the responder to serve the new head.
	root := t.TempDir()
	journalOK(t, os.Chmod(root, 0700))
	dir, err := os.Open(root)
	journalOK(t, err)
	pins := inventoryPins{dir: dir, anchor: prior.latest, syncFile: (*os.File).Sync}
	staged := func(context.Context) (upgradeCurrentReply, error) { return signed, nil }
	digest, err := signer.promoteRollback(ctx, staged, pins.current, pins.advance)
	journalOK(t, err)
	journalOK(t, dir.Close())
	pins.dir, err = os.Open(root)
	journalOK(t, err)
	defer pins.dir.Close()
	latest, err := pins.current(ctx)
	if err != nil || latest != digest || latest != signed.digest() {
		t.Fatal("lost promoted successor", err)
	}
	current := fixtureCurrentResponder(s, key, &signed, upgradeJournalScanner(data))
	current.latest = latest
	current.issuer = issuer
	s.Fetch = current.reply
	used, err := s.readJournal(ctx, data)
	if err != nil || len(used) != 1 || used[f.b.AuthorizationSHA256] != f.a.ID {
		t.Fatal("signed replay lost the rollback authorization", err)
	}
}
