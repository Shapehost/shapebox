package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestUpgradeFirstReportLockedJournal(t *testing.T) {
	for _, name := range []string{"stable", "other path", "other device", "other inode"} {
		t.Run(name, func(t *testing.T) { checkReportData(t, name) })
	}
}

type firstReportFixture struct {
	j                *upgradeJournalFixture
	w                upgradeIssuerWitness
	s                upgradeCurrentSource
	responder        upgradeCurrentResponder
	prior            upgradeIssuerHead
	row, dir, intent string
	raw              []byte
}

func newFirstReportFixture(t *testing.T, name string) firstReportFixture {
	t.Helper()
	return firstReportWithReceipt(t, name, nil)
}

func firstReportWithReceipt(t *testing.T, name string, prepare func(*upgradeFixture, *upgradeJournalReceipt)) firstReportFixture {
	t.Helper()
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
	if prepare != nil {
		var r upgradeJournalReceipt
		if !canonicalUpgradeRecord(records["receipt.json"], &r) {
			t.Fatal("invalid baseline receipt")
		}
		prepare(f, &r)
		records["receipt.json"] = string(upgradeJSON(t, r))
	}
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
	responder := fixtureCurrentResponder(s, key, &reply, nil)
	responder.issuer = pub
	return firstReportFixture{j, w, s, responder, prior, row, dir, records["intent.json"], raw}
}

func checkReportData(t *testing.T, name string) {
	f := newFirstReportFixture(t, name)
	j, w, s, prior, row, dir, raw := f.j, f.w, f.s, f.prior, f.row, f.dir, f.raw
	root, node, fetch := j.data.Name(), s.NodeID, w.Fetch
	compare := func() error {
		return w.compareFirstReportLocked(t.Context(), j.data, s, prior, []string{row}, node, raw, f.responder)
	}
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
			journalOK(t, os.WriteFile(root+"/replacement", []byte(f.intent), 0600))
			journalOK(t, os.Rename(root+"/replacement", dir+"/intent.json"))
		}
		return fetch(ctx, n, i, nonce)
	}
	if compare() == nil || calls != 2 {
		t.Fatal("missed journal replacement during issuer refresh", calls)
	}
	w.Fetch = fetch
	journalOK(t, os.Remove(dir+"/intent.json"))
	if compare() == nil {
		t.Fatal("incomplete journal")
	}
}

func TestUpgradeFirstReportWitness(t *testing.T) {
	for _, name := range []string{"stable", "second marker replacement", "late marker replacement", "wrong authorization", "planning", "planning signature", "wrong issuer", "wrong witness", "second observation drift"} {
		t.Run(name, func(t *testing.T) { checkFirstReportWitness(t, name) })
	}
}

func checkFirstReportWitness(t *testing.T, name string) {
	f := newFirstReportFixture(t, "stable")
	j, w, s, r, raw := f.j, f.w, f.s, f.responder, f.raw
	if name == "wrong authorization" {
		report, err := parseUpgradeReport(raw)
		journalOK(t, err)
		raw = bytes.Replace(raw, []byte(report.Authorization), []byte(hash([]byte("other"))), 1)
		_, err = parseUpgradeReport(raw)
		journalOK(t, err)
	}
	writeMarker := func(path string) {
		journalOK(t, os.WriteFile(path, raw, 0400))
		journalOK(t, os.Chown(path, int(UID), int(GID)))
	}
	writeMarker(j.pending)
	replaceMarker := func() {
		writeMarker(j.pending + ".new")
		journalOK(t, os.Rename(j.pending+".new", j.pending))
	}
	if name == "planning signature" {
		// Supply the correct head and fresh challenge, signed for planning.
		// Verify the signature independently before testing the report reader.
		planning, calls := s.Fetch, 0
		s.firstReportSHA256 = hash(raw)
		s.Fetch = func(ctx context.Context, node string, nonce [32]byte) (upgradeCurrentReply, error) {
			reply, err := planning(ctx, node, nonce)
			journalOK(t, err)
			msg := append([]byte(upgradeCurrentDomain), nonce[:]...)
			if reply.digest() != r.latest || !ed25519.Verify(s.Witness, append(msg, r.latest...), reply.Signature) {
				t.Fatal("invalid planning fixture")
			}
			calls++
			return reply, nil
		}
		got, digest, err := s.current(t.Context())
		if calls != 1 || err != ErrRecoveryRequired || digest != "" || got.Envelope != "" || got.Signature != nil || got.Proofs != nil {
			t.Fatal("first report reader did not reject a valid planning signature")
		}
		return
	}
	if name == "planning" {
		if _, err := r.replyLocked(t.Context(), j.data, s.NodeID, [32]byte{1}); err != ErrRecoveryRequired {
			t.Fatal("planning responder accepted terminal marker")
		}
		calls := 0
		s.Fetch = func(ctx context.Context, node string, n [32]byte) (upgradeCurrentReply, error) {
			calls++
			reply, err := r.replyFirstReportLocked(ctx, j.data, node, n, raw)
			journalOK(t, err)
			return reply, nil
		}
		// Neither planning nor a byte-different encoding may reuse a valid reply.
		for _, digest := range []string{"", hash(append(bytes.Clone(raw), ' '))} {
			s.firstReportSHA256 = digest
			got, d, err := s.current(t.Context())
			if err != ErrRecoveryRequired || d != "" || got.Envelope != "" || got.Signature != nil || got.Proofs != nil {
				t.Fatal("accepted report signature outside its exact transcript")
			}
		}
		if calls != 2 {
			t.Fatal("missing report challenges", calls)
		}
		return
	}
	s.Fetch = nil
	if name == "wrong issuer" || name == "wrong witness" {
		other, _, err := ed25519.GenerateKey(nil)
		journalOK(t, err)
		if name == "wrong issuer" {
			r.issuer = other
		} else {
			s.Witness = other
		}
	}
	observe, sign, fetch := r.observe, r.sign, w.Fetch
	observations, issuers := 0, 0
	var challenges [][32]byte
	r.observe = func(ctx context.Context) (upgradeCurrentReply, error) {
		observations++
		head, err := observe(ctx)
		if name == "second observation drift" && observations == 4 {
			head.Proofs = []string{head.Proofs[0] + " "}
		}
		return head, err
	}
	r.sign = func(ctx context.Context, msg []byte) ([]byte, error) {
		const domain = "linux_node_service_upgrade_first_report/v1\x00"
		if len(msg) != len(domain)+32+128 || string(msg[:len(domain)]) != domain || string(msg[len(domain)+32:]) != hash(raw)+r.latest {
			t.Fatal("wrong first report transcript")
		}
		nonce := [32]byte(msg[len(domain):])
		if nonce == [32]byte{} || len(challenges) > 0 && challenges[0] == nonce {
			t.Fatal("missing or repeated challenge")
		}
		challenges = append(challenges, nonce)
		if name == "second marker replacement" && len(challenges) == 2 {
			replaceMarker()
		}
		return sign(ctx, msg)
	}
	w.Fetch = func(ctx context.Context, n, i string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
		issuers++
		if name == "late marker replacement" && issuers == 2 {
			replaceMarker()
		}
		return fetch(ctx, n, i, nonce)
	}
	if name == "wrong authorization" {
		got, err := r.replyFirstReportLocked(t.Context(), j.data, s.NodeID, [32]byte{1}, raw)
		if err != ErrRecoveryRequired || got.Envelope != "" || got.Proofs != nil || got.Signature != nil {
			t.Fatal("released reply for wrong authorization")
		}
	}
	err := w.compareFirstReportLocked(t.Context(), j.data, s, f.prior, []string{f.row}, s.NodeID, raw, r)
	if name == "stable" {
		journalOK(t, err)
	} else if err != ErrRecoveryRequired {
		t.Fatal("expected recovery", err)
	}
	switch name {
	case "wrong authorization", "wrong issuer", "wrong witness":
		if len(challenges) != 0 {
			t.Fatal("signed despite mismatched pins")
		}
	case "second marker replacement":
		if len(challenges) != 2 || issuers != 1 {
			t.Fatal("missed marker replacement during signing")
		}
	case "second observation drift":
		if len(challenges) != 2 || observations != 4 || issuers != 1 {
			t.Fatal("missed changed final observation")
		}
	default:
		if len(challenges) != 2 || observations != 4 || issuers != 2 {
			t.Fatal("incomplete review", len(challenges), observations, issuers)
		}
	}
	got, err := os.ReadFile(j.pending)
	journalOK(t, err)
	if !bytes.Equal(got, raw) {
		t.Fatal("marker modified")
	}
	_, err = lockedUpgradeDataStamp(j.data)
	journalOK(t, err)
}

// A cold witness must still bind the first delivery to the exact marker.
// Neither planning nor a different capability may reuse its signature.
func storedReportFixture(t *testing.T) (firstReportFixture, inventoryPins, inventoryArchive, func(string)) {
	t.Helper()
	ctx := t.Context()
	f := newFirstReportFixture(t, "stable")
	r := f.responder
	writeMarker := func(path string) {
		journalOK(t, os.WriteFile(path, f.raw, 0400))
		journalOK(t, os.Chown(path, int(UID), int(GID)))
	}
	writeMarker(f.j.pending)
	open := func(path string) *os.File {
		journalOK(t, os.Chmod(path, 0700))
		dir, err := os.Open(path)
		journalOK(t, err)
		return dir
	}
	archiveRoot, pinRoot := t.TempDir(), t.TempDir()
	a := inventoryArchive{dir: open(archiveRoot), node: f.s.NodeID, witness: f.s.Witness, syncFile: (*os.File).Sync}
	pins := inventoryPins{dir: open(pinRoot), anchor: hash([]byte("previous")), syncFile: (*os.File).Sync}
	head, err := r.observe(ctx)
	journalOK(t, err)
	r.observe = nil
	digest, err := a.store(ctx, head)
	journalOK(t, err)
	if digest != r.latest {
		t.Fatal("unexpected archive digest")
	}
	journalOK(t, pins.advance(ctx, pins.anchor, digest))
	journalOK(t, a.dir.Close())
	journalOK(t, pins.dir.Close())
	a.dir, pins.dir = open(archiveRoot), open(pinRoot)
	t.Cleanup(func() { a.dir.Close(); pins.dir.Close() })
	f.responder = r
	return f, pins, a, writeMarker
}

func TestInventoryFirstReportLocked(t *testing.T) {
	for _, name := range []string{"stable", "stale_latest", "wrong_capability", "marker_exchange", "archive_exchange", "planning"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			f, pins, a, writeMarker := storedReportFixture(t)
			r := f.responder
			archiveRoot, digest := a.dir.Name(), r.latest
			var err error
			capability := bytes.Clone(f.raw)
			switch name {
			case "stale_latest":
				r.latest = pins.anchor
			case "wrong_capability":
				marker, err := parseUpgradeReport(f.raw)
				journalOK(t, err)
				capability = bytes.Replace(capability, []byte(marker.Authorization), []byte(hash(nil)), 1)
			}
			sign, calls := r.sign, 0
			r.sign = func(step context.Context, msg []byte) ([]byte, error) {
				calls++
				switch name {
				case "marker_exchange":
					writeMarker(f.j.pending + ".new")
					journalOK(t, os.Rename(f.j.pending+".new", f.j.pending))
				case "archive_exchange":
					path := archiveRoot + "/" + digest + ".snapshot"
					raw, err := os.ReadFile(path)
					journalOK(t, err)
					journalOK(t, os.WriteFile(path+".new", raw, 0600))
					journalOK(t, os.Rename(path+".new", path))
				}
				return sign(step, msg)
			}
			nonce := [32]byte{7}
			var reply upgradeCurrentReply
			if name == "planning" {
				reply, err = r.replyStoredLocked(ctx, f.j.data, pins, a, f.s.NodeID, nonce)
			} else {
				reply, err = r.replyStoredFirstReportLocked(ctx, f.j.data, pins, a, f.s.NodeID, nonce, capability)
			}
			if name == "stable" {
				if err != nil || calls != 1 || reply.digest() != digest || !ed25519.Verify(f.s.Witness, upgradeCurrentMessage(nonce, hash(f.raw), digest), reply.Signature) || ed25519.Verify(f.s.Witness, upgradeCurrentMessage(nonce, "", digest), reply.Signature) {
					t.Fatal("wrong stored first report transcript", err, calls)
				}
			} else {
				if err != ErrRecoveryRequired || reply.Envelope != "" || reply.Proofs != nil || reply.Signature != nil {
					t.Fatal("returned uncertain first report", err)
				}
				if name == "marker_exchange" || name == "archive_exchange" {
					if calls != 1 {
						t.Fatal("missed signing boundary", calls)
					}
				} else if calls != 0 {
					t.Fatal("signed invalid first report", calls)
				}
			}
			retained, err := os.ReadFile(f.j.pending)
			if err != nil || !bytes.Equal(retained, f.raw) {
				t.Fatal("lost original terminal marker", err)
			}
		})
	}
}

func TestStoredIssuerReview(t *testing.T) {
	for _, name := range []string{"stable", "early_archive", "late_archive", "late_pin", "late_marker", "late_journal", "late_signature", "missing_fetch", "stale_latest"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			f, pins, a, writeMarker := storedReportFixture(t)
			w, r := f.w, f.responder
			fetch, sign := w.Fetch, r.sign
			visits, signs := 0, 0
			r.sign = func(c context.Context, msg []byte) ([]byte, error) {
				signs++
				return sign(c, msg)
			}
			rewrite := func(path string) {
				t.Helper()
				raw, err := os.ReadFile(path)
				journalOK(t, err)
				var before, after unix.Stat_t
				journalOK(t, unix.Stat(path, &before))
				for range 100 {
					journalOK(t, os.WriteFile(path, raw, 0600))
					journalOK(t, unix.Stat(path, &after))
					if after.Ctim != before.Ctim {
						return
					}
					time.Sleep(time.Millisecond)
				}
				t.Fatal("rewrite did not advance ctime")
			}
			w.Fetch = func(c context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
				visits++
				if lock, err := pins.lock(c); err == nil {
					lock.Close()
					t.Fatal("issuer called without inventory lock")
				}
				h, sig, err := fetch(c, node, install, nonce)
				if err != nil || len(sig) != ed25519.SignatureSize {
					t.Fatal("issuer fixture failed", err)
				}
				if visits == 1 && name == "early_archive" {
					rewrite(a.dir.Name() + "/" + r.latest + ".snapshot")
				}
				if visits == 2 {
					switch name {
					case "late_archive":
						rewrite(a.dir.Name() + "/" + r.latest + ".snapshot")
					case "late_pin":
						rewrite(pins.dir.Name() + "/0001.pin")
					case "late_marker":
						writeMarker(f.j.pending + ".new")
						journalOK(t, os.Rename(f.j.pending+".new", f.j.pending))
					case "late_journal":
						rewrite(f.dir + "/intent.json")
					case "late_signature":
						sig[0] ^= 1
					}
				}
				return h, sig, err
			}
			wantVisits, wantSigns := 2, 2
			switch name {
			case "missing_fetch":
				w.Fetch = nil
				wantVisits, wantSigns = 0, 0
			case "stale_latest":
				r.latest = pins.anchor
				wantVisits, wantSigns = 0, 0
			case "early_archive":
				wantVisits, wantSigns = 1, 0
			}
			got, err := w.reviewStoredFirstReportLocked(ctx, f.j.data, f.s, f.prior, []string{f.row}, f.s.NodeID, f.raw, r, pins, a)
			if visits != wantVisits || signs != wantSigns {
				t.Fatal("unexpected witness calls", visits, signs, err)
			}
			if name == "stable" {
				journalOK(t, err)
				receipt, err := os.ReadFile(f.dir + "/receipt.json")
				journalOK(t, err)
				if got.Receipt != string(receipt) || got.Head.Count != 1 || got.Head.SHA256 != hash([]byte(f.row)) || got.Report.Receipt != hash(receipt) {
					t.Fatal("wrong issuer evidence")
				}
			} else if err != ErrRecoveryRequired || got != (upgradeReportIssuerEvidence{}) {
				t.Fatal("released uncertain evidence", err)
			}
			lock, err := pins.lock(ctx)
			journalOK(t, err)
			journalOK(t, lock.Close())
			raw, err := os.ReadFile(f.j.pending)
			if err != nil || !bytes.Equal(raw, f.raw) {
				t.Fatal("terminal marker lost")
			}
		})
	}
}
