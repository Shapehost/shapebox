package serviceinstall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Match the enrolled node client's compact saved state before qualification.
type stoppedUpgradeIdentity struct {
	Key         []byte `json:"key_pem"`
	CSR         []byte `json:"csr_pem"`
	Certificate []byte `json:"certificate_pem"`
	Node        string `json:"node_id"`
	Sequence    int64  `json:"sequence"`
	Server      string `json:"server_url"`
	ServerCA    string `json:"server_ca_sha256"`
	NodeCA      string `json:"node_ca_sha256"`
}

func stoppedFixture(t *testing.T, node string) (upgradeStartPins, stoppedUpgradeIdentity) {
	t.Helper()
	ca, signingKey, err := nodepki.CreateCA(time.Now())
	journalOK(t, err)
	defer clear(signingKey)
	issuer, err := nodepki.NewIssuer(ca, signingKey)
	journalOK(t, err)
	key, request, err := nodepki.GenerateAgentCSR()
	journalOK(t, err)
	t.Cleanup(func() { clear(key) })
	csr, err := nodepki.ParseCSR(request)
	journalOK(t, err)
	cert, _, err := issuer.Issue(csr, node, "lab")
	journalOK(t, err)
	block, _ := pem.Decode(cert)
	leaf, err := x509.ParseCertificate(block.Bytes)
	journalOK(t, err)
	pins := upgradeStartPins{
		node: node, serverURL: "https://cp.example", serverCAHash: hash([]byte("server")),
		nodeCA: ca, nodeCAHash: hash(ca), certificate: sha256.Sum256(leaf.Raw), expires: leaf.NotAfter,
	}
	s := stoppedUpgradeIdentity{key, request, cert, node, 17, pins.serverURL, pins.serverCAHash, pins.nodeCAHash}
	return pins, s
}

// Standalone probes supply the same lock the installed path borrows.
func captureUpgradeStart(ctx context.Context, data *os.File, pins upgradeStartPins, baseline func(context.Context) (nodeHealthBaseline, error)) (nodeHealthAttempt, error) {
	if data == nil {
		return nodeHealthAttempt{}, ErrRecoveryRequired
	}
	marker, err := openUpgradeReportMarker(data)
	if err != nil {
		return nodeHealthAttempt{}, ErrRecoveryRequired
	}
	defer marker.close()
	lock, err := pinUpgradeAgentLock(marker.state)
	if err != nil {
		return nodeHealthAttempt{}, ErrRecoveryRequired
	}
	attempt, err := captureLockedUpgradeStart(ctx, data, pins, lock, baseline)
	if lock.close() != nil || upgradeReviewExpired(ctx) {
		return nodeHealthAttempt{}, ErrRecoveryRequired
	}
	return attempt, err
}

func TestCaptureUpgradeStart(t *testing.T) {
	base, saved := stoppedFixture(t, strings.Repeat("a", 32))
	pending := upgradegrant.Pending{Authorization: hash([]byte("authorization")), Plan: hash([]byte("plan"))}
	for _, name := range []string{
		"stable", "zero", "last_usable", "negative", "exhausted", "duplicate_sequence",
		"node", "server", "server_ca", "node_ca", "certificate", "expires", "authorization", "plan",
		"identity_mode", "identity_owner", "identity_link", "identity_symlink", "state_mode",
		"busy", "missing_lock", "lock_mode", "shared_data", "revoked", "ack", "temporary", "canceled",
		"late_identity", "late_sequence", "late_lock", "late_pending", "late_state", "late_revoked",
		"late_ack", "late_temporary", "late_data_unlock", "late_cancel", "late_plan", "late_error",
	} {
		t.Run(name, func(t *testing.T) {
			j := newUpgradeJournal(t, 0)
			journalOK(t, os.Chmod(j.data.Name(), 0700))
			state := j.data.Name() + "/service-agent"
			id, lock := state+"/identity.json", state+"/lock"
			ack, revoked := state+"/"+nodeHealthAckName, state+"/revoked.json"
			write := func(path string, body []byte, mode os.FileMode) {
				t.Helper()
				journalOK(t, exclusive(path, body, mode))
				journalOK(t, os.Chown(path, int(UID), int(GID)))
			}
			replace := func(path string, body []byte, mode os.FileMode) {
				t.Helper()
				write(path+".new", body, mode)
				journalOK(t, os.Rename(path+".new", path))
			}
			pins, s := base, saved
			pins.pending = pending
			switch name {
			case "zero":
				s.Sequence = 0
			case "last_usable":
				s.Sequence = math.MaxInt64 - 1
			case "negative":
				s.Sequence = -1
			case "exhausted":
				s.Sequence = math.MaxInt64
			}
			raw := upgradeJSON(t, s)
			if name == "duplicate_sequence" {
				raw = bytes.Replace(raw, []byte(`"sequence":17`), []byte(`"sequence":19,"sequence":17`), 1)
			}
			defer clear(raw)
			marker := upgradeJSON(t, pending)
			write(id, raw, 0600)
			write(lock, nil, 0600)
			write(j.pending, marker, 0400)
			other, err := os.Open(lock)
			journalOK(t, err)
			defer other.Close()
			compete := func() error { return unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB) }
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch name {
			case "node":
				pins.node = strings.Repeat("b", 32)
			case "server":
				pins.serverURL = "https://other.example"
			case "server_ca":
				pins.serverCAHash = hash([]byte("other"))
			case "node_ca":
				pins.nodeCAHash = hash([]byte("other"))
			case "certificate":
				pins.certificate[0] ^= 1
			case "expires":
				pins.expires = pins.expires.Add(time.Second)
			case "authorization":
				pins.pending.Authorization = hash([]byte("other"))
			case "plan":
				pins.pending.Plan = hash([]byte("other"))
			case "identity_mode":
				journalOK(t, os.Chmod(id, 0644))
			case "identity_owner":
				journalOK(t, os.Chown(id, 0, 0))
			case "identity_link":
				journalOK(t, os.Link(id, id+".linked"))
			case "identity_symlink":
				journalOK(t, os.Rename(id, id+".original"))
				journalOK(t, os.Symlink(id+".original", id))
			case "state_mode":
				journalOK(t, os.Chmod(state, 0755))
			case "busy":
				journalOK(t, compete())
			case "missing_lock":
				journalOK(t, os.Remove(lock))
			case "lock_mode":
				journalOK(t, os.Chmod(lock, 0644))
			case "shared_data":
				journalOK(t, unix.Flock(int(j.data.Fd()), unix.LOCK_SH))
			case "revoked":
				write(revoked, nil, 0600)
			case "ack":
				write(ack, nil, 0400)
			case "temporary":
				journalOK(t, os.Symlink("missing", ack+".tmp"))
			case "canceled":
				cancel()
			}
			calls := 0
			got, err := captureUpgradeStart(ctx, j.data, pins, func(step context.Context) (nodeHealthBaseline, error) {
				calls++
				if step.Err() != nil || !errors.Is(compete(), unix.EWOULDBLOCK) {
					t.Fatal("baseline outside live agent lock")
				}
				_, err := lockedUpgradeDataStamp(j.data)
				journalOK(t, err)
				b := nodeHealthBaseline{plan: pins.pending.Plan, from: 1}
				switch name {
				case "late_identity":
					replace(id, raw, 0600)
				case "late_sequence":
					s.Sequence++
					journalOK(t, os.WriteFile(id, upgradeJSON(t, s), 0600))
				case "late_lock":
					replace(lock, nil, 0600)
				case "late_pending":
					replace(j.pending, marker, 0400)
				case "late_state":
					journalOK(t, os.Rename(state, state+".old"))
					journalOK(t, os.Mkdir(state, 0700))
					journalOK(t, os.Chown(state, int(UID), int(GID)))
					for _, path := range []string{id, lock, j.pending} {
						journalOK(t, os.Rename(state+".old"+strings.TrimPrefix(path, state), path))
					}
				case "late_revoked":
					write(revoked, nil, 0600)
				case "late_ack":
					write(ack, nil, 0400)
				case "late_temporary":
					write(ack+".tmp", nil, 0400)
				case "late_data_unlock":
					journalOK(t, unix.Flock(int(j.data.Fd()), unix.LOCK_UN))
				case "late_cancel":
					cancel()
				case "late_plan":
					b.plan = hash([]byte("different plan"))
				case "late_error":
					return b, errors.New("baseline unavailable")
				}
				return b, nil
			})
			valid := name == "stable" || name == "zero" || name == "last_usable"
			wantCalls := 0
			if valid || strings.HasPrefix(name, "late_") {
				wantCalls = 1
			}
			if calls != wantCalls {
				t.Fatalf("baseline calls %d, want %d", calls, wantCalls)
			}
			if name != "busy" {
				journalOK(t, compete())
			}
			if !valid {
				if !errors.Is(err, ErrRecoveryRequired) || got != (nodeHealthAttempt{}) {
					t.Fatal("failed capture released partial evidence", err)
				}
				return
			}
			journalOK(t, err)
			if got.beforeSequence != s.Sequence || got.plan != pending.Plan || got.from != 1 {
				t.Fatal("wrong pre-start observation")
			}
			root, err := lockedUpgradeDataStamp(j.data)
			journalOK(t, err)
			record, err := openUpgradeReportMarker(j.data)
			journalOK(t, err)
			defer record.close()
			if !got.origin.matches(root, record, base.node) {
				t.Fatal("baseline lost the stopped installation")
			}
			for path, want := range map[string][]byte{id: raw, j.pending: marker, lock: nil} {
				read, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(read, want) {
					t.Fatal("capture changed stopped state")
				}
				clear(read)
			}
		})
	}
}
