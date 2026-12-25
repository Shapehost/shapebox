//go:build integration && unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

type assignmentChildPins struct {
	Retained, Latest             teardownAssignmentAnchor
	Inventory, Execution, Digest [32]byte
}

// The supervisor provisions two fixture phases under one account. It never
// loads the signing seed. A fresh process sees only the node and nonce on
// stdin, with no inherited database settings or connection.
func newAssignmentChild(t *testing.T, ctx context.Context) (
	[32]byte,
	func(context.Context, string, [32]byte) (teardownAssignmentAnchor, []byte, error),
	func(teardownAssignmentAnchor, teardownAssignmentAnchor, [32]byte, [32]byte, []byte),
	func(string),
) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(root, 0700) != nil {
		t.Fatal("private witness directory")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	init := exec.CommandContext(ctx, exe, "-test.run=^TestColdCustodianChild$")
	init.Dir = root
	init.Env = []string{"SHAPEBOX_TEST_COLD_CHILD=init", "GORACE=atexit_sleep_ms=0"}
	var pub bytes.Buffer
	init.Stderr = &pub
	if err := init.Run(); err != nil || pub.Len() != ed25519.PublicKeySize {
		t.Fatal("witness setup", err)
	}

	var phase, next string
	provision := func(retained, latest teardownAssignmentAnchor, inventory, execution [32]byte, snapshot []byte) {
		t.Helper()
		dir, err := os.MkdirTemp(root, "phase-")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(assignmentChildPins{retained, latest, inventory, execution, sha256.Sum256(snapshot)})
		if err != nil || os.WriteFile(filepath.Join(dir, "pins"), raw, 0600) != nil ||
			os.WriteFile(filepath.Join(dir, "snapshot"), snapshot, 0600) != nil {
			t.Fatal("provision witness phase")
		}
		phase = dir
	}
	fetch := func(step context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
		t.Helper()
		var zero teardownAssignmentAnchor
		mode := next
		next = ""
		if phase == "" || !pairedCustodyLive(step) || !reviewIdentity.MatchString(node) || nonce == [32]byte{} {
			return zero, nil, ErrConflict
		}
		cmd := exec.CommandContext(step, exe, "-test.run=^TestAssignmentWitnessChild$")
		cmd.Dir = phase
		cmd.Env = []string{"SHAPEBOX_TEST_WITNESS_CHILD=serve", "GORACE=atexit_sleep_ms=0"}
		if mode != "" {
			cmd.Env[0] = "SHAPEBOX_TEST_WITNESS_CHILD=" + mode
		}
		cmd.Stdin = bytes.NewReader(append(nonce[:], node...))
		var result bytes.Buffer
		cmd.Stderr = &result
		err := cmd.Run()
		if mode != "" {
			want := map[string]int{"interrupt": 27, "late_snapshot": 28}[mode]
			if want == 0 || err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want || result.Len() != 0 {
				t.Fatal("unexpected witness fault", mode, err)
			}
			return zero, nil, ErrConflict
		}
		if err != nil || !pairedCustodyLive(step) || result.Len() <= ed25519.SignatureSize || result.Len() > 1024 {
			t.Fatal("missing witness reply", err)
		}
		sig := result.Next(ed25519.SignatureSize)
		var head teardownAssignmentAnchor
		if json.Unmarshal(result.Bytes(), &head) != nil || head.NodeID != node {
			t.Fatal("invalid witness head")
		}
		body, err := json.Marshal(head)
		if err != nil || !bytes.Equal(body, result.Bytes()) {
			t.Fatal("noncanonical witness head")
		}
		// The authority verifies the signature over its nonce and this head.
		return head, sig, nil
	}
	return [32]byte(pub.Bytes()), fetch, provision, func(mode string) { next = mode }
}

func TestAssignmentWitnessChild(t *testing.T) {
	mode := os.Getenv("SHAPEBOX_TEST_WITNESS_CHILD")
	if mode == "" {
		t.Skip("requires private witness fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := io.ReadAll(io.LimitReader(os.Stdin, 32+128+1))
	if err != nil || len(req) <= 32 || len(req) > 32+128 {
		t.Fatal("invalid challenge")
	}
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	seedFile, err := openPairedPrivate(ctx, filepath.Join(filepath.Dir(dir), "seed"), 32, 32)
	if err != nil {
		t.Fatal(err)
	}
	defer seedFile.close()
	var seed [32]byte
	defer clear(seed[:])
	if readColdInput(ctx, seedFile, &seed) != nil {
		t.Fatal("invalid witness seed")
	}
	key := ed25519.NewKeyFromSeed(seed[:])
	defer clear(key)
	file, err := openPairedPrivate(ctx, filepath.Join(dir, "pins"), 1, 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer file.close()
	var pins assignmentChildPins
	raw := make([]byte, file.record.size)
	if _, err := file.file.ReadAt(raw, 0); err != nil || json.Unmarshal(raw, &pins) != nil {
		t.Fatal("invalid witness pins")
	}
	canonical, err := json.Marshal(pins)
	if err != nil || !bytes.Equal(canonical, raw) || !file.intact() {
		t.Fatal("noncanonical witness pins")
	}
	path := filepath.Join(dir, "snapshot")
	w := teardownAssignmentWitness{retained: pins.Retained, inventory: pins.Inventory, execution: pins.Execution, witness: [32]byte(key.Public().(ed25519.PublicKey))}
	exchanged := false
	w.sign = func(step context.Context, message []byte) ([]byte, error) {
		if !file.intact() || !coldInputMatches(step, seedFile, &seed) {
			return nil, ErrConflict
		}
		sig := ed25519.Sign(key, message)
		switch mode {
		case "serve":
		case "interrupt":
			os.Exit(27)
		case "late_snapshot":
			snapshot, err := os.ReadFile(path)
			defer clear(snapshot)
			if err != nil || sha256.Sum256(snapshot) != pins.Digest || os.WriteFile(path+".new", snapshot, 0600) != nil || os.Rename(path+".new", path) != nil {
				t.Fatal("exchange witness snapshot")
			}
			exchanged = true
		default:
			t.Fatal("unknown witness mode")
		}
		return sig, nil
	}
	head, sig, err := w.replySnapshot(ctx, path, pins.Digest, pins.Latest, string(req[32:]), [32]byte(req))
	if exchanged && err == ErrConflict && head == (teardownAssignmentAnchor{}) && sig == nil && pairedCustodyLive(ctx) {
		os.Exit(28)
	}
	if err != nil || mode != "serve" || !file.intact() || !coldInputMatches(ctx, seedFile, &seed) {
		t.Fatal("witness refused challenge")
	}
	body, err := json.Marshal(head)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stderr.Write(append(sig, body...)); err != nil {
		t.Fatal(err)
	}
}
