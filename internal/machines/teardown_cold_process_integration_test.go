//go:build integration && unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
	"golang.org/x/sys/unix"
)

// A fresh process owns each challenge. The ephemeral signer is provisioned
// once, before the export, and only its public key returns to the issuer.
// The fixture uses a shared OS identity and simulated retention at commit.
func TestColdCustodianChild(t *testing.T) {
	mode := os.Getenv("SHAPEBOX_TEST_COLD_CHILD")
	if mode == "" {
		t.Skip("requires private custody fixture")
	}
	if mode == "init" {
		pub, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(key)
		f, err := os.OpenFile("seed", os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		seed := key.Seed()
		defer clear(seed)
		_, err = f.Write(seed)
		if f.Close() != nil || err != nil {
			t.Fatal("fixture seed")
		}
		if _, err = os.Stderr.Write(pub); err != nil {
			t.Fatal(err)
		}
		return
	}
	if mode != "serve" && mode != "interrupt" {
		t.Fatal("unknown child mode")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	load := func(name string) [32]byte {
		f, err := openPairedPrivate(ctx, filepath.Join(dir, name), 32, 32)
		if err != nil {
			t.Fatal("missing fixture input")
		}
		defer f.close()
		var buf [32]byte
		if n, err := f.file.ReadAt(buf[:], 0); n != len(buf) || err != nil || !f.intact() {
			t.Fatal("bad fixture input")
		}
		return buf
	}
	seed := load("seed")
	key := ed25519.NewKeyFromSeed(seed[:])
	clear(seed[:])
	defer clear(key)
	source := retainedColdSuccessor{path: filepath.Join(dir, "successor"), key: [32]byte(key.Public().(ed25519.PublicKey)), pin: load("digest"), witness: load("witness"),
		sign: func(_ context.Context, msg []byte) ([]byte, error) {
			sig := ed25519.Sign(key, msg)
			if mode == "interrupt" {
				os.Exit(27)
			}
			return sig, nil
		}}
	conn := coldFixtureConn(t, os.NewFile(3, "custodian"))
	err = source.serve(ctx, conn)
	if err == ErrConflict {
		os.Exit(28)
	}
	if err != nil {
		t.Fatal("custody response failed")
	}
}

func coldFixtureConn(t *testing.T, f *os.File) net.Conn {
	t.Helper()
	c, err := net.FileConn(f)
	if f.Close() != nil || err != nil {
		t.Fatal("open custody socket")
	}
	return c
}

func TestTeardownColdProcessHandoff(t *testing.T) {
	for _, name := range []string{"process_restart", "lost_reply", "pin_drift"} {
		t.Run(name, func(t *testing.T) { coldProcessReview(t, name, "") })
	}
}

func TestTeardownJointColdProcessHandoff(t *testing.T) {
	coldProcessReview(t, "lost_reply", jointInventoryChild(t))
}

func coldProcessReview(t *testing.T, name, child string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := func(ctx context.Context, mode string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestColdCustodianChild$")
		cmd.Dir = dir
		cmd.Env = []string{"SHAPEBOX_TEST_COLD_CHILD=" + mode, "GORACE=atexit_sleep_ms=0"}
		return cmd
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	initCmd := command(ctx, "init")
	var result bytes.Buffer
	initCmd.Stderr = &result
	err = initCmd.Run()
	pub := result.Bytes()
	if err != nil || len(pub) != 32 {
		t.Fatal("custodian setup failed", err)
	}
	fixture := coldRetentionFixture{public: [32]byte(pub)}
	requests := 0
	fixture.retain = func(p teardownExportPins, o teardownproof.PairedRevalidation, key, witness [32]byte, _ teardownReviewSigner) coldRetentionReply {
		raw, err := encodeColdSuccessorRecord(p, o, key, witness)
		if err != nil {
			t.Fatal(err)
		}
		pin := sha256.Sum256(raw)
		save := func(file string, b []byte) {
			if err := os.WriteFile(filepath.Join(dir, file), b, 0600); err != nil {
				t.Fatal(err)
			}
		}
		save("successor", raw)
		save("digest", pin[:])
		save("witness", witness[:])
		return func(step context.Context, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
			requests++
			mode, want := "serve", 0
			if name == "lost_reply" && requests == 2 {
				mode, want = "interrupt", 27
			}
			if name == "pin_drift" && requests == 3 {
				pin[0] ^= 1
				save("digest", pin[:])
				want = 28
			}
			step, stop := context.WithTimeout(step, 6*time.Second)
			defer stop()
			pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
			if err != nil {
				t.Fatal(err)
			}
			unix.CloseOnExec(pair[0])
			unix.CloseOnExec(pair[1])
			server := os.NewFile(uintptr(pair[1]), "custodian")
			defer server.Close()
			client := coldFixtureConn(t, os.NewFile(uintptr(pair[0]), "issuer"))
			defer client.Close()
			cmd := command(step, mode)
			cmd.ExtraFiles = []*os.File{server}
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			server.Close()
			head, sig, fetchErr := fetchColdSuccessor(step, client, nonce)
			waitErr := cmd.Wait()
			if step.Err() != nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want || (waitErr == nil) != (want == 0) {
				t.Fatal("unexpected custody process outcome", requests, waitErr)
			}
			if want != 0 && (fetchErr != ErrConflict || head != (teardownAssignmentAnchor{}) || sig != nil) {
				t.Fatal("released incomplete response")
			}
			return head, sig, fetchErr
		}
	}
	checkColdInstallation(t, name, child, &fixture)
	want := 4
	if name == "pin_drift" {
		want = 3
	}
	if requests != want {
		t.Fatal("unexpected number of fresh readers", requests)
	}
}
