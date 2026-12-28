//go:build integration && unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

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
	if mode != "serve" && mode != "interrupt" && mode != "seed_drift" {
		t.Fatal("unknown child mode")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	seedFile, err := openPairedPrivate(ctx, filepath.Join(dir, "seed"), 32, 32)
	if err != nil {
		t.Fatal("missing fixture seed")
	}
	defer seedFile.close()
	var seed [32]byte
	defer clear(seed[:])
	if readColdInput(ctx, seedFile, &seed) != nil {
		t.Fatal("invalid fixture seed")
	}
	key := ed25519.NewKeyFromSeed(seed[:])
	defer clear(key)
	sign := func(step context.Context, msg []byte) ([]byte, error) {
		if !coldInputMatches(step, seedFile, &seed) {
			return nil, ErrConflict
		}
		sig := ed25519.Sign(key, msg)
		if mode == "interrupt" {
			os.Exit(27)
		}
		if mode == "seed_drift" {
			if err := os.WriteFile("seed", make([]byte, 32), 0600); err != nil {
				t.Fatal("change fixture seed")
			}
		}
		return sig, nil
	}
	source, release, err := openColdSuccessorInputs(ctx, filepath.Join(dir, "successor"), filepath.Join(dir, "digest"), filepath.Join(dir, "witness"), [32]byte(key.Public().(ed25519.PublicKey)), sign)
	if err != nil {
		t.Fatal("missing fixture inputs")
	}
	defer release()
	inputs := source.inputs
	source.inputs = func(step context.Context) bool { return inputs(step) && coldInputMatches(step, seedFile, &seed) }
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
	for _, name := range []string{"process_restart", "lost_reply", "pin_drift", "seed_drift"} {
		t.Run(name, func(t *testing.T) { coldProcessReview(t, name, "") })
	}
}

func TestTeardownJointColdProcessHandoff(t *testing.T) {
	coldProcessReview(t, "lost_reply", jointInventoryChild(t))
}

func coldProcessReview(t *testing.T, name, child string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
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
	// Both callers challenge the same witness across the disclosure.
	// The supervisor supplies snapshots but never loads the signing seed.
	witness, fetch, provision, fault := newAssignmentChild(t, ctx)
	var completed [2]int
	var current teardownAssignmentAnchor
	phases := 0
	fixture.assignment = teardownAssignmentAuthority{Witness: witness[:], Fetch: func(step context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
		head, sig, err := fetch(step, node, nonce)
		if err == nil {
			if phases < 1 || phases > 2 || head != current || len(sig) != ed25519.SignatureSize {
				t.Fatal("wrong cold witness phase")
			}
			completed[phases-1]++
		}
		return head, sig, err
	}}
	fixture.fault = fault
	execution, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	clear(key)
	fixture.provision = func(step context.Context, reader *Store, scope teardownReviewScope, tip, latest teardownAssignmentAnchor, approved *approvedTeardownExport) {
		phases++
		if phases > 2 || (phases == 1) != (approved == nil) {
			t.Fatal("unexpected witness phase")
		}
		rows, err := coldInstallationRows(step, reader.db, scope, latest, approved)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := encodeAssignmentSnapshot(step, latest, rows)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(raw)
		provision(step, tip, latest, scope.Key, [32]byte(execution), raw)
		current = latest
	}
	requests := 0
	fixture.publish = func(ctx context.Context, f coldPublicationFixture) coldRetentionReply {
		pin := f.publishForProcess(t, ctx, fixture.public, dir, name == "process_restart")
		save := func(file string, b []byte) {
			if err := os.WriteFile(filepath.Join(dir, file), b, 0600); err != nil {
				t.Fatal(err)
			}
		}
		save("digest", pin[:])
		save("witness", f.authority.Witness)
		return func(step context.Context, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
			requests++
			mode, want := "serve", 0
			if name == "lost_reply" && requests == 2 {
				mode, want = "interrupt", 27
			}
			if name == "seed_drift" && requests == 3 {
				mode, want = "seed_drift", 28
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
	if phases != 2 {
		t.Fatal("missing witness snapshot")
	}
	if name == "lost_reply" {
		if completed != [2]int{9, 11} {
			t.Fatal("missing cold witness processes", completed)
		}
		t.Logf("cold witness processes before=%d after=%d joint=%t", completed[0], completed[1], child != "")
	}
	want := 4
	if name == "pin_drift" || name == "seed_drift" {
		want = 3
	}
	if requests != want {
		t.Fatal("unexpected number of fresh readers", requests)
	}
}
