package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the actual published journal under its original lock. Only the
// predecessor is empty. The signer and fresh reader both scan the full DATA
// directory and must agree about the single consumed authorization.
func testCapturedRollback(t *testing.T, data *os.File, f *upgradeFixture, catalog map[string]upgradeReleaseArchive, evidence rollbackWitnessEvidence, pin coldObservationPin) {
	t.Helper()
	ctx := t.Context()
	if pin.Digest == "" {
		t.Fatal("missing retained observation")
	}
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
	archivePath := t.TempDir()
	journalOK(t, os.Chmod(archivePath, 0700))
	openArchive := func() *os.File {
		t.Helper()
		dir, err := os.Open(archivePath)
		journalOK(t, err)
		t.Cleanup(func() { dir.Close() })
		return dir
	}
	archive := inventoryArchive{dir: openArchive(), node: s.NodeID, witness: witness, syncFile: (*os.File).Sync}
	predecessor, err := archive.store(ctx, retained)
	journalOK(t, err)
	if predecessor != retained.digest() {
		t.Fatal("wrong predecessor digest")
	}
	journalOK(t, archive.dir.Close())
	archive.dir = openArchive()
	prior := fixtureCurrentResponder(s, key, &retained, func(_ upgradeSnapshot, _ verifyUpgradeRecords) (upgradeConsumption, error) {
		return upgradeConsumption{}, nil
	})
	prior.issuer = issuer
	prior.observe = func(step context.Context) (upgradeCurrentReply, error) { return archive.load(step, predecessor) }
	s.Fetch = prior.reply
	if used, err := s.readJournal(ctx, data); err != ErrRecoveryRequired || used != nil {
		t.Fatal("predecessor authorized the published rollback")
	}

	prefix := initialUpgradeIssuerHead(s.NodeID, install)
	row := string(upgradeJSON(t, upgradeIssuerEntry{1, prefix.SHA256, strings.Repeat("c", 32), hash([]byte("request")), f.sign(t)}))
	signer := rollbackSnapshotSigner{
		prior: prior, scan: upgradeJournalScanner(data), issuerPrefix: prefix, rows: []string{row},
		observe: pin.load,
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
	successor, err := archive.store(ctx, signed)
	journalOK(t, err)
	if successor != signed.digest() {
		t.Fatal("wrong successor digest")
	}
	journalOK(t, archive.dir.Close())
	archive.dir = openArchive()
	staged := func(step context.Context) (upgradeCurrentReply, error) { return archive.load(step, successor) }
	// Commit the real append but lose its reply. The failed promotion
	// must not disclose a digest or attempt to advance a second time.
	advances := 0
	lost := func(step context.Context, previous, next string) error {
		advances++
		if advances != 1 || previous != predecessor || next != successor {
			t.Fatal("unexpected promotion attempt", advances)
		}
		journalOK(t, pins.advance(step, previous, next))
		return ErrRecoveryRequired
	}
	if got, err := signer.promoteRollback(ctx, staged, pins.current, lost); err != ErrRecoveryRequired || got != "" || advances != 1 {
		t.Fatal("released uncertain promotion", got, err, advances)
	}
	pinPath := filepath.Join(root, "0001.pin")
	committed, err := os.Stat(pinPath)
	journalOK(t, err)
	journalOK(t, dir.Close())
	journalOK(t, archive.dir.Close())
	testPromotionReaders(t, data, signer, pin, archivePath, root, successor)
	archive.dir = openArchive()
	pins.dir, err = os.Open(root)
	journalOK(t, err)
	defer pins.dir.Close()

	// Reconcile the reopened stores with the independently retained
	// successor, without the original observer or a snapshot signing key.
	signer.prior.observe = nil
	signer.prior.sign = nil
	digest, err := signer.recoverPromotion(ctx, pins, archive, signed.digest())
	if err != nil || digest != successor {
		t.Fatal("failed to recover committed promotion", err)
	}
	entries, err := os.ReadDir(root)
	journalOK(t, err)
	reopened, err := os.Stat(pinPath)
	journalOK(t, err)
	if len(entries) != 1 || !os.SameFile(committed, reopened) || !committed.ModTime().Equal(reopened.ModTime()) {
		t.Fatal("recovery changed the committed pin")
	}
	latest, err := pins.current(ctx)
	if err != nil || latest != digest || latest != signed.digest() {
		t.Fatal("lost promoted successor", err)
	}
	current := fixtureCurrentResponder(s, key, &signed, nil)
	current.latest = digest
	current.issuer = issuer
	current.observe = nil
	s.Fetch = func(step context.Context, node string, nonce [32]byte) (upgradeCurrentReply, error) {
		return current.replyStoredLocked(step, data, pins, archive, node, nonce)
	}
	used, err := s.readJournal(ctx, data)
	if err != nil || len(used) != 1 || used[f.b.AuthorizationSHA256] != f.a.ID {
		t.Fatal("signed replay lost the rollback authorization", err)
	}

	// Substitute a validly framed observation with the same signed envelope
	// but different proof bytes at the pinned name.
	altered := upgradeCurrentReply{Envelope: signed.Envelope, Proofs: []string{evidence.historical + " "}}
	other, err := archive.store(ctx, altered)
	journalOK(t, err)
	if other == latest {
		t.Fatal("proof change did not change digest")
	}
	journalOK(t, os.Rename(filepath.Join(archivePath, other+".snapshot"), filepath.Join(archivePath, latest+".snapshot")))
	if _, _, err := s.current(ctx); err != ErrRecoveryRequired {
		t.Fatal("accepted substituted proof")
	}
	if got, err := pins.current(ctx); err != nil || got != latest {
		t.Fatal("archive change moved the independent pin", err)
	}
	if got, err := prior.observe(ctx); err != nil || got.digest() != predecessor {
		t.Fatal("lost retained predecessor", err)
	}
}
