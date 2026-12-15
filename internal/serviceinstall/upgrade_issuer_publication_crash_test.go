//go:build darwin || linux

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A one-successor, file-backed test store. Link claims slot 1 exactly
// once, even across processes. Sync the contents and directory before
// simulating a lost acknowledgement. The two directories share a disk.
func linkPublication(t *testing.T, dir, slot string, data []byte) {
	t.Helper()
	file, err := os.CreateTemp(dir, "candidate-")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = file.Write(data); err != nil {
		t.Fatal(err)
	}
	if err = file.Sync(); err != nil {
		t.Fatal(err)
	}
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.Link(file.Name(), filepath.Join(dir, slot)); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(file.Name()); err != nil {
		t.Fatal(err)
	}
	d, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = d.Sync(); err != nil {
		t.Fatal(err)
	}
}

func (f issuerPublicationFixture) filePublisher(t *testing.T, root, stop string) upgradeIssuerPublication {
	t.Helper()
	p := f.publisher(t)
	checkpoint, history := filepath.Join(root, "checkpoint"), filepath.Join(root, "history")
	read := func(dir string) ([]byte, error) {
		if raw, err := os.ReadFile(filepath.Join(dir, "0")); err != nil || !bytes.Equal(raw, upgradeJSON(t, f.Prior)) {
			return nil, ErrRecoveryRequired
		}
		b, err := os.ReadFile(filepath.Join(dir, "1"))
		if os.IsNotExist(err) {
			return nil, nil
		}
		if err != nil || len(b) == 0 {
			return nil, ErrRecoveryRequired
		}
		return b, nil
	}
	p.checkpoint = func(context.Context) (upgradeIssuerStatement, error) {
		raw, err := read(checkpoint)
		if raw == nil {
			return f.Prior, err
		}
		var s upgradeIssuerStatement
		if json.Unmarshal(raw, &s) != nil || !bytes.Equal(raw, upgradeJSON(t, s)) {
			return s, ErrRecoveryRequired
		}
		return s, nil
	}
	p.history = func(context.Context) (upgradeIssuerStatement, []string, error) {
		raw, err := read(history)
		if raw == nil {
			return f.Prior, []string{}, err
		}
		s := f.Prior
		s.Count, s.Head = 1, hash(raw)
		return s, []string{string(raw)}, nil
	}
	p.reserve = func(ctx context.Context, prior, next upgradeIssuerStatement) error {
		if s, err := p.checkpoint(ctx); err != nil || s != prior || prior != f.Prior {
			return ErrRecoveryRequired
		}
		linkPublication(t, checkpoint, "1", upgradeJSON(t, next))
		if stop == "checkpoint" {
			os.Exit(73)
		}
		return nil
	}
	p.commit = func(ctx context.Context, prior upgradeIssuerStatement, row string) error {
		if s, _, err := p.history(ctx); err != nil || s != prior || prior != f.Prior {
			return ErrRecoveryRequired
		}
		linkPublication(t, history, "1", []byte(row))
		if stop == "history" {
			os.Exit(74)
		}
		return nil
	}
	return p
}

func TestUpgradeIssuerPublicationCrash(t *testing.T) {
	if stop := os.Getenv("SHAPEBOX_TEST_ISSUER_EXIT"); stop != "" {
		var f issuerPublicationFixture
		if err := json.NewDecoder(os.Stdin).Decode(&f); err != nil {
			t.Fatal(err)
		}
		p := f.filePublisher(t, ".", stop)
		if err := p.publish(t.Context(), f.Next, []string{f.Row}); err != nil {
			t.Fatal(err)
		}
		t.Fatal("missed interruption")
	}
	grant := newUpgradeFixture(t)
	f := publicationWithGrant(t, grant)
	review, window, envelope := reservationInputs(t, f, grant.a)
	root := t.TempDir()
	for _, store := range []string{"checkpoint", "history"} {
		dir := filepath.Join(root, store)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		linkPublication(t, dir, "0", upgradeJSON(t, f.Prior))
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	crash := func(stop string, code int) {
		t.Helper()
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestUpgradeIssuerPublicationCrash$")
		cmd.Env = append(os.Environ(), "SHAPEBOX_TEST_ISSUER_EXIT="+stop)
		cmd.Dir = root
		cmd.Stdin = bytes.NewReader(upgradeJSON(t, f))
		out, err := cmd.CombinedOutput()
		if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != code {
			t.Fatalf("missed %s interruption: %v %s", stop, err, out)
		}
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	// Read through the actual issuer responder, including both independent
	// checkpoint challenges on each successful reply.
	check := func(p upgradeIssuerPublication, want upgradeIssuerStatement) {
		t.Helper()
		r := upgradeIssuerResponder{prior: f.Prior, trust: f.Trust, key: [32]byte(pub), journal: [32]byte{3}, publishers: [][32]byte{{2}},
			checkpoint: upgradeIssuerWitness{Key: p.key[:], Fetch: p.reply},
			observe: func(c context.Context) (upgradeIssuerObservation, error) {
				head, rows, err := p.history(c)
				return upgradeIssuerObservation{head, rows, upgradeConsumption{}}, err
			},
			sign: func(_ context.Context, msg []byte) ([]byte, error) { return ed25519.Sign(key, msg), nil }}
		h, sig, err := r.reply(ctx, f.Prior.NodeID, f.Prior.Installation, [32]byte{7})
		if want == (upgradeIssuerStatement{}) {
			if err != ErrRecoveryRequired || sig != nil || h != (upgradeIssuerHead{}) {
				t.Fatal("unconfirmed head available")
			}
		} else if err != nil || len(sig) != ed25519.SignatureSize || h != (upgradeIssuerHead{want.Count, want.Head}) {
			t.Fatal("unexpected head", h, err)
		}
	}
	fork := strings.Replace(f.Row, hash([]byte("original")), hash([]byte("other")), 1)
	alternate := f.Next
	alternate.Head = hash([]byte(fork))
	p := f.filePublisher(t, root, "")
	if !p.verify(ctx, alternate, []string{fork}) {
		t.Fatal("invalid competing candidate")
	}
	compare := func(want upgradeReservationState) {
		t.Helper()
		reader := p
		reader.reserve, reader.commit, reader.sign = nil, nil, nil
		got, err := reader.compareReservation(ctx, review, envelope, window, func() time.Time { return grant.now })
		if got != want || err != nil {
			t.Fatal("unexpected reservation after process exit", got, err)
		}
	}
	check(p, f.Prior)
	crash("checkpoint", 73)
	compare(upgradeReservationPending)
	if p.retained(ctx) != f.Next || p.committed(ctx) != f.Prior {
		t.Fatal("expected only a reservation")
	}
	check(p, upgradeIssuerStatement{})
	if p.publish(ctx, alternate, []string{fork}) == nil {
		t.Fatal("replaced reservation")
	}
	crash("history", 74)
	compare(upgradeReservationCommitted)
	check(p, f.Next)
	if p.publish(ctx, alternate, []string{fork}) == nil {
		t.Fatal("accepted fork")
	}
	if err := p.publish(ctx, f.Next, []string{f.Row}); err != nil {
		t.Fatal("exact replay failed", err)
	}
	check(p, f.Next)
}
