//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// The fixture authority lives outside both supervisor processes.
func provisionPairedReservation(t *testing.T, e teardownproof.PairedRevalidation) pairedReservationAuthority {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "supervisor")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	pin, err := pinPairedReservation(path, e)
	if err != nil {
		t.Fatal(err)
	}
	return pin
}

type reservationFixture struct {
	Authority pairedReservationAuthority
	Expected  teardownproof.PairedRevalidation
	Client    teardownproof.QualifiedClient
}

func reservedPairedSession(t *testing.T, ctx context.Context, e teardownproof.PairedRevalidation, client teardownproof.QualifiedClient, key [32]byte) (*pairedServiceSession, error) {
	t.Helper()
	pin := provisionPairedReservation(t, e)
	s, held, err := pin.reserve(t, ctx, e, client, key)
	if err == nil {
		t.Cleanup(held.close)
	}
	return s, err
}

func TestPairedRequestSigner(t *testing.T) {
	final, key, _, _ := pairedHTTPFixture(t)
	history := teardownproof.PairedChallenge{Expected: final.Expected}
	raw, err := history.Encode([32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"once", "changed", "foreign", "before", "during", "canceled", "error"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			s, err := reservedPairedSession(t, ctx, final.Expected, final.Client, final.Plan.ResponseKey)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			lose := func() {
				t.Helper()
				if err := os.Remove(s.reservation.file.Name()); err != nil {
					t.Fatal(err)
				}
			}
			reply, err := s.respond(raw, func(step context.Context, _ teardownproof.PairedChallenge, _ [32]byte, _ serviceReviewBinding, msg []byte) ([]byte, error) {
				sign := s.requestSigner(msg, func(_ context.Context, input []byte) ([]byte, error) {
					calls++
					if !bytes.Equal(input, raw) {
						t.Fatal("sent a substituted request to the signer")
					}
					sig := ed25519.Sign(key, input)
					switch name {
					case "during":
						lose()
					case "canceled":
						cancel()
					case "error":
						return sig, ErrConflict
					}
					return sig, nil
				})
				// Simulate custody work between HTTP admission and signing.
				switch name {
				case "changed":
					msg[0] ^= 1
				case "foreign":
					e := final.Expected
					e.ExportSHA256 = fmt.Sprintf("%064x", 1234567)
					other, err := reservedPairedSession(t, ctx, e, final.Client, final.Plan.ResponseKey)
					if err != nil {
						t.Fatal(err)
					}
					s.reservation = other.reservation
				case "before":
					lose()
				}
				sig, err := sign(step, msg)
				if again, bad := sign(step, raw); bad != ErrConflict || again != nil {
					t.Fatal("reused a signing attempt")
				}
				if name != "once" && (err != ErrConflict || sig != nil) {
					t.Fatal("signature escaped the request guard")
				}
				return sig, err
			})
			if name == "once" {
				if err != nil || calls != 1 || s.completed != 1 || !ed25519.Verify(final.Plan.ResponseKey[:], raw, reply) {
					t.Fatal("missing verified signature")
				}
				return
			}
			want := 1
			if name == "changed" || name == "foreign" || name == "before" {
				want = 0
			}
			if err != ErrConflict || calls != want || reply != nil || !s.failed || s.completed != 0 {
				t.Fatal("wrong signing boundary", calls, err)
			}
		})
	}
}

func TestPairedReservationRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if os.Getenv("SHAPEBOX_TEST_RESERVATION_CHILD") == "1" {
		var fixture reservationFixture
		if err := json.NewDecoder(os.Stdin).Decode(&fixture); err != nil {
			t.Fatal(err)
		}
		// Generate an independent response key on every restart. The
		// original private key never leaves the first supervisor.
		pub, signer, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		e := fixture.Expected
		raw, err := e.Message([32]byte{9})
		if err != nil {
			t.Fatal(err)
		}
		session, held, err := fixture.Authority.reserve(t, ctx, e, fixture.Client, [32]byte(pub))
		if err == ErrConflict && session == nil && held == nil {
			fmt.Println("reservation refused before signing")
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		defer held.close()
		var issued, published int
		issue := func(_ context.Context, _ teardownproof.PairedChallenge, _ [32]byte, _ serviceReviewBinding, b []byte) ([]byte, error) {
			if !held.intact() || !bytes.Equal(b, raw) {
				t.Fatal("unreserved signing request")
			}
			issued++
			return ed25519.Sign(signer, b), nil
		}
		reply, err := session.exchange(raw, issue, func(signature []byte) error {
			if !ed25519.Verify(pub, raw, signature) {
				t.Fatal("invalid attempted delivery")
			}
			published++
			return ErrConflict // delivery started, flush outcome unknown
		})
		if err != ErrConflict || reply != nil || issued != 1 || published != 1 || session.live() || !held.intact() {
			t.Fatal("uncertain delivery did not retire the session")
		}
		fmt.Println("reservation spent after uncertain delivery")
		return
	}

	local, _, _, _ := pairedHTTPFixture(t)
	pin := provisionPairedReservation(t, local.Expected)
	input, err := json.Marshal(reservationFixture{pin, local.Expected, local.Client})
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"reservation spent after uncertain delivery", "reservation refused before signing"} {
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestPairedReservationRestart$")
		cmd.Env = []string{"SHAPEBOX_TEST_RESERVATION_CHILD=1"}
		cmd.Stdin = bytes.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte(want+"\n")) {
			t.Fatalf("expected %q: %v %s", want, err, out)
		}
	}
	// A repeated pin of the same directory must still hit O_EXCL.
	again, err := pinPairedReservation(pin.Path, local.Expected)
	if err != nil {
		t.Fatal(err)
	}
	if s, h, err := again.reserve(t, ctx, local.Expected, local.Client, local.Plan.ResponseKey); err != ErrConflict || s != nil || h != nil {
		t.Fatal("occupied export slot accepted")
	}
}

func TestPairedReservationAuthority(t *testing.T) {
	local, _, _, _ := pairedHTTPFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	pin := provisionPairedReservation(t, local.Expected)
	refuse := func(e teardownproof.PairedRevalidation) {
		t.Helper()
		if s, h, err := pin.reserve(t, ctx, e, local.Client, local.Plan.ResponseKey); err != ErrConflict || s != nil || h != nil {
			t.Fatal("accepted substituted authority or export")
		}
	}
	other := local.Expected
	other.ExportSHA256 = fmt.Sprintf("%064x", 1234567)
	refuse(other)
	if err := os.Rename(pin.Path, pin.Path+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(pin.Path, 0700); err != nil {
		t.Fatal(err)
	}
	refuse(local.Expected)

	pin = provisionPairedReservation(t, local.Expected)
	if err := os.WriteFile(filepath.Join(pin.Path, "spent-"+pin.Export), nil, 0600); err != nil {
		t.Fatal(err)
	}
	pin, err := pinPairedReservation(pin.Path, local.Expected)
	if err != nil {
		t.Fatal(err)
	}
	refuse(local.Expected)
}

func TestPairedReservationLoss(t *testing.T) {
	for i, name := range []string{"before_issue", "during_issue", "during_publish"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			local, signer, _, _ := pairedHTTPFixture(t)
			pin := provisionPairedReservation(t, local.Expected)
			s, held, err := pin.reserve(t, ctx, local.Expected, local.Client, local.Plan.ResponseKey)
			if err != nil {
				t.Fatal(err)
			}
			defer held.close()
			lose := func(at int) {
				if i != at {
					return
				}
				path := held.file.Name()
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(pin.Export), 0600); err != nil {
					t.Fatal(err)
				}
			}
			msg, err := local.Expected.Message([32]byte{9})
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			lose(0)
			reply, err := s.exchange(msg, func(_ context.Context, _ teardownproof.PairedChallenge, _ [32]byte, _ serviceReviewBinding, b []byte) ([]byte, error) {
				calls++
				lose(1)
				return ed25519.Sign(signer, b), nil
			}, func([]byte) error {
				calls++
				lose(2)
				return nil
			})
			if err != ErrConflict || reply != nil || calls != i || s.live() || s.completed != 0 {
				t.Fatal("reservation loss accepted", calls, err)
			}
		})
	}
}

// These unit fixtures exercise reservation and publication independently
// of the full supervisor record reconstruction in pairedSupervisorProvision.open.
func (a pairedReservationAuthority) reserve(t *testing.T, ctx context.Context, e teardownproof.PairedRevalidation, client teardownproof.QualifiedClient, key [32]byte) (*pairedServiceSession, *pairedPrivateFile, error) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "authority")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "record")
	if err := os.WriteFile(path, []byte{1}, 0600); err != nil {
		t.Fatal(err)
	}
	record, err := openPairedPrivate(ctx, path, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(record.close)
	return a.reserveProvision(ctx, e, client, key, record)
}

func TestPairedReservationProvision(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	local, _, _, _ := pairedHTTPFixture(t)
	a := provisionPairedReservation(t, local.Expected)
	refuse := func(f *pairedPrivateFile) {
		t.Helper()
		if s, held, err := a.reserveProvision(ctx, local.Expected, local.Client, local.Plan.ResponseKey, f); err != ErrConflict || s != nil || held != nil {
			t.Fatal("missing or co-located provision accepted")
		}
		if _, err := os.Lstat(filepath.Join(a.Path, "spent-"+a.Export)); !os.IsNotExist(err) {
			t.Fatal("spent before provision", err)
		}
	}
	refuse(nil)
	path := filepath.Join(a.Path, "record")
	if err := os.WriteFile(path, []byte{1}, 0600); err != nil {
		t.Fatal(err)
	}
	var err error
	a, err = pinPairedReservation(a.Path, local.Expected)
	if err != nil {
		t.Fatal(err)
	}
	file, err := openPairedPrivate(ctx, path, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer file.close()
	refuse(file)
	s, held, err := a.reserve(t, ctx, local.Expected, local.Client, local.Plan.ResponseKey)
	if err != nil {
		t.Fatal(err)
	}
	defer held.close()
	s.provision = nil
	if s.live() {
		t.Fatal("reservation outlived provision")
	}
}
