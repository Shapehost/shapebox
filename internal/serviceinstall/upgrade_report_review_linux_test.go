package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUpgradeFirstReportLockedJournal(t *testing.T) {
	for _, name := range []string{"stable", "other path", "other device", "other inode"} {
		t.Run(name, func(t *testing.T) { checkReportData(t, name) })
	}
}
func checkReportData(t *testing.T, name string) {
	j := newUpgradeJournal(t, 0)
	root := j.data.Name()
	journalOK(t, os.Chmod(root, 0700))
	var st unix.Stat_t
	journalOK(t, unix.Fstat(int(j.data.Fd()), &st))
	f := newUpgradeFixture(t)
	p := &f.e.Installed
	p.Config.Installer.DataDir, p.Snapshot.DataDir = root, root
	p.Snapshot.DataDevice, p.Snapshot.DataInode = uint64(st.Dev), st.Ino
	switch name {
	case "other path":
		p.Config.Installer.DataDir, p.Snapshot.DataDir = root+"-other", root+"-other"
	case "other device":
		p.Snapshot.DataDevice++
	case "other inode":
		p.Snapshot.DataInode++
	}
	p.NodeConfig.SHA256 = hash(upgradeNodeSource(t, *p, f.a.NodeID))
	p.HelperPreflight.SHA256 = hash(upgradeJSON(t, p.Config.Installer))
	*p = sealFixture(*p)
	f.e.Host = p.Snapshot
	f.e.Host.ObservedAt = f.now
	f.b.FromPlanSHA256 = p.Digest
	f, catalog := archiveUpgrade(t, f, "new")
	initialUpgradeFixture(t, f, catalog)
	node, install := f.a.NodeID, f.b.FromReceiptSHA256
	intent := installIntentBytes(f.e.Installed)
	journalOK(t, os.WriteFile(root+"/service-install/intent.json", intent, 0600))
	journalOK(t, os.WriteFile(root+"/service-install/complete.json", []byte(f.initial.Completion), 0600))
	records := upgradeRecords(t, f, upgradeReplayFixture().Attempts[1])
	plan, receipt := hash([]byte(records["plan.json"])), hash([]byte(records["receipt.json"]))
	dir := root + "/service-upgrade/0001-" + plan
	journalOK(t, os.MkdirAll(dir, 0700))
	for name, raw := range records {
		journalOK(t, os.WriteFile(dir+"/"+name, []byte(raw), 0600))
	}
	journal, key, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	pub, signer, err := ed25519.GenerateKey(nil)
	journalOK(t, err)
	snap := upgradeSnapshot{1, node, hash(intent), install, receipt}
	reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, snap)), Proofs: []string{string(upgradeJSON(t, upgradeHistoricalProof{f.e, f.now}))}}
	s := fixtureUpgradeSource(journal, key, node, &reply)
	s.Initial, s.Releases = f.initial, catalog
	prior := initialUpgradeIssuerHead(node, install)
	auth := f.sign(t)
	row := string(upgradeJSON(t, upgradeIssuerEntry{1, prior.SHA256, strings.Repeat("c", 32), hash([]byte("request")), auth}))
	statement := upgradeIssuerStatement{node, install, hash(f.e.RuntimeTrust), 1, hash([]byte(row))}
	r := upgradeIssuerResponder{prior: upgradeIssuerStatement{node, install, statement.Trust, 0, prior.SHA256}, trust: string(f.e.RuntimeTrust), key: [32]byte(pub), journal: [32]byte(journal)}
	for _, a := range catalog {
		r.publishers = append(r.publishers, [32]byte(a.Key))
	}
	r.checkpoint = fixtureIssuerCheckpoint(t, statement)
	r.observe = func(context.Context) (upgradeIssuerObservation, error) {
		return upgradeIssuerObservation{statement, []string{row}, upgradeConsumption{hash(auth): f.a.ID}}, nil
	}
	r.sign = func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(signer, b), nil }
	w := upgradeIssuerWitness{Key: pub, Fetch: r.reply}
	raw := []byte(fmt.Sprintf(`{"authorization_sha256":%q,"plan_sha256":%q,"receipt_sha256":%q,"outcome":"completed"}`, hash(auth), plan, receipt))
	compare := func() error { return w.compareFirstReport(t.Context(), j.data, s, prior, []string{row}, node, raw) }
	if compare() == nil {
		t.Fatal("missing terminal marker")
	}
	journalOK(t, os.WriteFile(j.pending, raw, 0400))
	journalOK(t, os.Chown(j.pending, int(UID), int(GID)))
	if name != "stable" {
		if compare() != ErrRecoveryRequired {
			t.Fatal("different DATA accepted")
		}
		return
	}
	journalOK(t, compare())
	if used, err := s.readJournal(t.Context(), j.data); err == nil || used != nil {
		t.Fatal("planning accepted terminal marker")
	}
	got, err := os.ReadFile(j.pending)
	journalOK(t, err)
	if string(got) != string(raw) {
		t.Fatal("marker modified")
	}
	// Even a same-byte replacement during the last issuer challenge must
	// invalidate the observation, despite an unchanged terminal marker.
	calls := 0
	w.Fetch = func(ctx context.Context, n, i string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
		calls++
		if calls == 2 {
			journalOK(t, os.WriteFile(root+"/replacement", []byte(records["intent.json"]), 0600))
			journalOK(t, os.Rename(root+"/replacement", dir+"/intent.json"))
		}
		return r.reply(ctx, n, i, nonce)
	}
	if compare() == nil || calls != 2 {
		t.Fatal("missed journal replacement during issuer refresh", calls)
	}
	w.Fetch = r.reply
	journalOK(t, os.Remove(dir+"/intent.json"))
	if compare() == nil {
		t.Fatal("incomplete journal")
	}
}
