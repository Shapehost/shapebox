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

// Keep only a single recognized failure code. Never forward process
// output, paths, request bytes or key material to the test log.
type assignmentFailureStage byte

const (
	witnessUnknown assignmentFailureStage = iota
	witnessSetup
	witnessPin
	witnessExchange
	witnessSigner
	witnessSigned
	witnessRecheck
)

func (s *assignmentFailureStage) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if *s == witnessUnknown && len(p) == 1 && p[0] >= byte(witnessSetup) && p[0] <= byte(witnessRecheck) {
		*s = assignmentFailureStage(p[0])
	} else {
		*s = 255
	}
	return len(p), nil
}

func (s assignmentFailureStage) String() string {
	names := [...]string{"unknown", "setup", "pin", "exchange", "signer", "after signing", "final check"}
	if int(s) >= len(names) {
		return "unknown"
	}
	return names[s]
}

func TestAssignmentFailureStage(t *testing.T) {
	var stage assignmentFailureStage
	stage.Write([]byte{byte(witnessSigner)})
	if stage.String() != "signer" {
		t.Fatal("missing failure stage")
	}
	stage.Write([]byte("unexpected"))
	stage.Write([]byte{byte(witnessSetup)})
	if stage.String() != "unknown" {
		t.Fatal("accepted mixed output")
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestAssignmentWitnessChild$")
	cmd.Dir = filepath.Join(t.TempDir(), "phase")
	if err = os.Mkdir(cmd.Dir, 0700); err != nil {
		t.Fatal(err)
	}
	cmd.Env = []string{"SHAPEBOX_TEST_WITNESS_CHILD=serve", "GORACE=atexit_sleep_ms=0"}
	stage = witnessUnknown
	cmd.Stderr = &stage
	if cmd.Run() == nil || stage != witnessSetup {
		t.Fatal("expected setup failure", stage)
	}
}

// The digest arrives independently on descriptor 3. Descriptor 4 is
// the only channel for the request and signed response.
func assignmentChildExchange(t *testing.T, ctx context.Context, cmd *exec.Cmd, node string, nonce, key [32]byte, refusal bool) (teardownAssignmentAnchor, []byte, error) {
	t.Helper()
	client, server := coldStreamPair(t)
	defer client.Close()
	file, err := server.File()
	if err != nil {
		t.Fatal(err)
	}
	server.Close()
	cmd.ExtraFiles = append(cmd.ExtraFiles, file)
	var stage assignmentFailureStage
	if !refusal {
		cmd.Stderr = &stage
	}
	start := time.Now()
	err = cmd.Start()
	file.Close()
	if err != nil {
		t.Fatal(err)
	}
	if refusal {
		// Distinguish an empty refusal from malformed or partial output.
		req := append(nonce[:], node...)
		n, writeErr := client.Write(req)
		closeErr := client.CloseWrite()
		out, readErr := io.ReadAll(io.LimitReader(client, 1))
		waitErr := cmd.Wait()
		if writeErr != nil || n != len(req) || closeErr != nil || readErr != nil || len(out) != 0 {
			t.Fatal("expected empty witness refusal", writeErr, closeErr, readErr)
		}
		return teardownAssignmentAnchor{}, nil, waitErr
	}
	started := time.Since(start)
	head, sig, err := fetchAssignmentWitness(ctx, client, node, nonce, key)
	fetched := time.Since(start)
	waitErr := cmd.Wait()
	if err != nil || waitErr != nil {
		t.Fatalf("failed witness exchange stage=%s start=%s fetch=%s total=%s parent=%v exchange=%v child=%v", stage, started, fetched-started, time.Since(start), ctx.Err(), err, waitErr)
	}
	return head, sig, nil
}

// The supervisor provisions two fixture phases under one account. It never
// loads the signing seed. A fresh process sees only the node and nonce on
// the request stream, with no inherited database settings or connection.
func newAssignmentChild(t *testing.T, ctx context.Context) (
	[32]byte,
	func(context.Context, string, [32]byte) (teardownAssignmentAnchor, []byte, error),
	func(context.Context, teardownAssignmentAnchor, teardownAssignmentAnchor, [32]byte, [32]byte, []byte),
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

	replay := filepath.Join(root, "replay")
	if err := os.Mkdir(replay, 0700); err != nil {
		t.Fatal(err)
	}
	if err := initAssignmentReplay(ctx, replay, [32]byte(pub.Bytes())); err != nil {
		t.Fatal("witness replay setup", err)
	}

	var phase, previous, next string
	custody := filepath.Join(root, "custody")
	if err := os.Mkdir(custody, 0700); err != nil {
		t.Fatal(err)
	}
	var prior [32]byte
	provision := func(step context.Context, retained, latest teardownAssignmentAnchor, inventory, execution [32]byte, snapshot []byte) {
		t.Helper()
		dir, err := os.MkdirTemp(root, "phase-")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(assignmentWitnessPins{Retained: retained, Latest: latest, Inventory: inventory, Execution: execution, Witness: [32]byte(pub.Bytes()), Digest: sha256.Sum256(snapshot)})
		if err != nil || os.WriteFile(filepath.Join(dir, "pins"), raw, 0600) != nil ||
			os.WriteFile(filepath.Join(dir, "snapshot"), snapshot, 0600) != nil {
			t.Fatal("provision witness phase")
		}
		// Only the retention writer receives the reviewed pair. Wait for it
		// to exit before allowing a fresh reader to answer any challenge.
		current := sha256.Sum256(raw)
		writer := exec.CommandContext(step, exe, "-test.run=^TestAssignmentRetentionChild$")
		writer.Dir = custody
		writer.Env = []string{"SHAPEBOX_TEST_RETAIN_CHILD=1", "GORACE=atexit_sleep_ms=0"}
		writer.Stdin = bytes.NewReader(append(prior[:], current[:]...))
		if err := writer.Run(); err != nil {
			t.Fatal("retention writer", err)
		}
		if phase == "" {
			prior = current
		} else {
			prior = [32]byte{}
		}
		previous, phase = phase, dir
	}
	run := func(step context.Context, node string, nonce [32]byte, mode string) (teardownAssignmentAnchor, []byte, error) {
		t.Helper()
		var zero teardownAssignmentAnchor
		if phase == "" || !pairedCustodyLive(step) || !reviewIdentity.MatchString(node) || nonce == [32]byte{} {
			if mode != "" {
				t.Fatal("fault did not reach witness process", mode)
			}
			return zero, nil, ErrConflict
		}
		cmd := exec.CommandContext(step, exe, "-test.run=^TestAssignmentWitnessChild$")
		cmd.Dir = phase
		if mode == "stale_phase" {
			if previous == "" || previous == phase {
				t.Fatal("missing previous phase")
			}
			cmd.Dir = previous
		}
		// Supply the supervisor's current digest independently of the request
		// and the selected directory, even when testing a restored directory.
		var head teardownAssignmentAnchor
		var sig []byte
		var runErr error
		held := withAssignmentPin(step, custody, previous != "", func(current [32]byte) error {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			n, err := w.Write(current[:])
			if w.Close() != nil || err != nil || n != len(current) {
				t.Fatal("send current pin")
			}
			cmd.ExtraFiles = []*os.File{r}
			cmd.Env = []string{"SHAPEBOX_TEST_WITNESS_CHILD=serve", "GORACE=atexit_sleep_ms=0"}
			if mode != "" {
				cmd.Env[0] = "SHAPEBOX_TEST_WITNESS_CHILD=" + mode
			}
			head, sig, runErr = assignmentChildExchange(t, step, cmd, node, nonce, [32]byte(pub.Bytes()), mode != "" && mode != "late_retention")
			return nil
		})
		if mode == "late_retention" {
			if held != ErrConflict || runErr != nil || len(sig) != ed25519.SignatureSize {
				t.Fatal("expected buffered reply and failed custody recheck", held, runErr)
			}
			return zero, nil, ErrConflict
		}
		if held != nil {
			t.Fatal("retained witness pin unavailable", held)
		}
		err := runErr
		if mode != "" {
			want := map[string]int{"interrupt": 27, "late_snapshot": 28, "stale_phase": 29, "replay": 30}[mode]
			if want == 0 || err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want || sig != nil {
				t.Fatal("unexpected witness fault", mode, err)
			}
			return zero, nil, ErrConflict
		}
		if err != nil || !pairedCustodyLive(step) {
			t.Fatal("missing witness reply", err)
		}
		return head, sig, nil
	}
	// Inject duplicates below the supervisor's own nonce check. Each run
	// uses a new witness process and reopens the current custody pin.
	var predecessorNonce [32]byte
	fetch := func(step context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
		t.Helper()
		mode := next
		next = ""
		if mode == "cross_phase_replay" {
			if previous == "" || predecessorNonce == [32]byte{} || nonce == predecessorNonce {
				t.Fatal("missing distinct predecessor challenge")
			}
			return run(step, node, predecessorNonce, "replay")
		}
		head, sig, err := run(step, node, nonce, mode)
		if mode == "interrupt" {
			return run(step, node, nonce, "replay")
		}
		if previous == "" && err == nil {
			predecessorNonce = nonce
		}
		return head, sig, err
	}
	return [32]byte(pub.Bytes()), fetch, provision, func(mode string) { next = mode }
}

func TestAssignmentRetentionChild(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_RETAIN_CHILD") != "1" {
		t.Skip("requires private retention fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	input, err := io.ReadAll(io.LimitReader(os.Stdin, 65))
	if err != nil || len(input) != 64 {
		t.Fatal("invalid retention pair")
	}
	dir, err := os.Getwd()
	if err != nil || retainAssignmentPin(ctx, dir, [32]byte(input), [32]byte(input[32:])) != nil {
		t.Fatal("retention failed")
	}
}

func TestAssignmentWitnessChild(t *testing.T) {
	mode := os.Getenv("SHAPEBOX_TEST_WITNESS_CHILD")
	if mode == "" {
		t.Skip("requires private witness fixture")
	}
	stage := witnessSetup
	defer func() {
		if t.Failed() {
			_, _ = os.Stderr.Write([]byte{byte(stage)})
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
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
	stage = witnessPin
	source := os.NewFile(3, "current")
	if source == nil {
		t.Fatal("missing current pin")
	}
	pin, err := io.ReadAll(io.LimitReader(source, 33))
	if source.Close() != nil || err != nil || len(pin) != 32 {
		t.Fatal("invalid current pin")
	}
	stage = witnessExchange
	path := filepath.Join(dir, "snapshot")
	exchanged, called := false, false
	sign := func(step context.Context, message []byte) ([]byte, error) {
		stage = witnessSigner
		called = true
		if mode == "stale_phase" || mode == "replay" {
			t.Fatal("unsafe challenge reached signer", mode)
		}
		if !coldInputMatches(step, seedFile, &seed) {
			return nil, ErrConflict
		}
		sig := ed25519.Sign(key, message)
		stage = witnessSigned
		switch mode {
		case "serve":
		case "late_retention":
			// A same-byte replacement outside the snapshot directory is visible
			// only to the supervisor holding the retained descriptors.
			target := filepath.Join(filepath.Dir(dir), "custody", "successor")
			if os.WriteFile(target+".new", pin, 0600) != nil || os.Rename(target+".new", target) != nil {
				t.Fatal("replace retained pin")
			}
		case "interrupt":
			os.Exit(27)
		case "late_snapshot":
			snapshot, err := os.ReadFile(path)
			defer clear(snapshot)
			if err != nil || os.WriteFile(path+".new", snapshot, 0600) != nil || os.Rename(path+".new", path) != nil {
				t.Fatal("exchange witness snapshot")
			}
			exchanged = true
		default:
			t.Fatal("unknown witness mode")
		}
		return sig, nil
	}
	replay := filepath.Join(filepath.Dir(dir), "replay")
	pub := [32]byte(key.Public().(ed25519.PublicKey))
	conn := coldFixtureConn(t, os.NewFile(4, "assignment"))
	err = servePinnedAssignmentWitness(ctx, conn, path, filepath.Join(dir, "pins"), replay, [32]byte(pin), pub, sign, func(step context.Context) bool { return coldInputMatches(step, seedFile, &seed) })
	if err == ErrConflict && pairedCustodyLive(ctx) {
		if exchanged {
			os.Exit(28)
		}
		if mode == "stale_phase" && !called {
			os.Exit(29)
		}
		if mode == "replay" && !called {
			os.Exit(30)
		}
	}
	if err == nil {
		stage = witnessRecheck
	}
	if err != nil || (mode != "serve" && mode != "late_retention") || !coldInputMatches(ctx, seedFile, &seed) {
		t.Fatal("witness refused challenge")
	}
}
