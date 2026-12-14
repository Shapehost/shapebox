//go:build linux || darwin

package serviceinstall

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/enrollment"
)

func TestTicketRetirementHistory(t *testing.T) {
	r, s := retirementReview(t)
	const prior = 11
	root, err := r.retirementRoot(prior)
	if err != nil {
		t.Fatal(err)
	}
	encode := func(prev string, current ticketRestart, issuer enrollment.TicketReceipt) []byte {
		t.Helper()
		raw, err := json.Marshal(retirementObservation{
			Previous: prev, Boot: current.boot, Invocation: current.invocation, Node: current.node, Fingerprint: current.fingerprint,
			Sequence: current.sequence, InputAbsent: current.inputAbsent, CredentialAbsent: current.credentialAbsent,
			InstalledSourceAbsent: current.installedSourceAbsent, State: current.state, Mount: current.mount, Files: current.files, Issuer: issuer,
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	first := encode(root, s, r.issuer)
	s.files = slices.DeleteFunc(s.files, func(f record) bool { return f.Path == configRoot+"/ticket" })
	s.installedSourceAbsent = true
	second := encode(hash(first), s, r.issuer)
	reboot := s
	reboot.boot, reboot.state.BootID = hiBootB, hiBootB
	reboot.sequence++
	reboot.invocation = strings.Repeat("3", 32)
	third := encode(hash(second), reboot, r.issuer)
	head := hash(third)
	dir := t.TempDir()
	var records [][]byte
	for i, b := range [][]byte{first, second, third} {
		path := filepath.Join(dir, []string{"restart", "removed", "reboot"}[i])
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, raw)
	}
	resumed, err := r.replayRetirement(prior, records, head, r.issuer)
	if err != nil {
		t.Fatal(err)
	}
	if err := resumed.verifyAfterRemoval(reboot, r.issuer); err != nil {
		t.Fatal(err)
	}
	s.sequence = reboot.sequence + 1
	s.invocation = strings.Repeat("4", 32)
	if !errors.Is(resumed.verifyAfterRemoval(s, r.issuer), ErrRecoveryRequired) {
		t.Fatal("superseded boot accepted after replay")
	}
	refuse := func(name string, review ticketRetirement, seq int64, rows [][]byte, pin string, fresh enrollment.TicketReceipt) {
		t.Helper()
		got, err := review.replayRetirement(seq, rows, pin, fresh)
		if !errors.Is(err, ErrRecoveryRequired) || !reflect.DeepEqual(got, ticketlessInstallation{}) {
			t.Errorf("%s returned a usable history or wrong error: %v", name, err)
		}
	}
	refuse("missing removal", r, prior, records[:1], hash(first), r.issuer)
	refuse("truncated", r, prior, records[:2], head, r.issuer)
	refuse("spliced", r, prior, [][]byte{first, third}, head, r.issuer)
	refuse("duplicate", r, prior, [][]byte{first, second, second}, hash(second), r.issuer)
	refuse("prior sequence", r, prior-1, records, head, r.issuer)
	refuse("oversize", r, prior, make([][]byte, 1025), head, r.issuer)
	refuse("trailing bytes", r, prior, [][]byte{first, append(slices.Clone(second), ' ')}, hash(append(slices.Clone(second), ' ')), r.issuer)
	other := r
	other.releaseReview = hash([]byte("another review"))
	refuse("release review", other, prior, records, head, r.issuer)
	other = r
	other.before.State.Inode++
	refuse("original install", other, prior, records, head, r.issuer)
	revoked := r.issuer
	revoked.NodeRevoked = true
	refuse("fresh revocation", r, prior, records, head, revoked)
	bad := encode(hash(first), s, revoked)
	refuse("historical revocation", r, prior, [][]byte{first, bad}, hash(bad), r.issuer)
	bad = encode(hash(first), reboot, r.issuer)
	refuse("missing initial restart", r, prior, [][]byte{second, bad}, hash(bad), r.issuer)
}
