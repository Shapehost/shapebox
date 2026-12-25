//go:build integration && unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"
)

const (
	assignmentIssuerRuns   = 9
	assignmentCustodyReads = 5 // initial anchor and four scope checks
	changedCustodyRun      = assignmentIssuerRuns - 1
)

// Each new issuer gets the same public key and socket path.
// Only the custodian receives the bootstrap record and holds the key.
func startAssignmentCustodian(t *testing.T, proof assignmentCustodyProof) (assignmentCustodySocket, [32]byte) {
	t.Helper()
	socket := assignmentSocketPath(t)
	raw, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestTeardownAssignmentIssuerRestart$")
	cmd.Env = []string{"SHAPEBOX_TEST_ASSIGNMENT_CUSTODIAN=1", "GORACE=atexit_sleep_ms=0"}
	cmd.Stdin = bytes.NewReader(raw)
	cmd.Env = append(cmd.Env, "SHAPEBOX_TEST_CUSTODY_SOCKET="+socket)
	response, outbound, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer response.Close()
	defer outbound.Close()
	cmd.ExtraFiles = []*os.File{outbound}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	outbound.Close()
	t.Cleanup(func() {
		if t.Failed() {
			cancel()
		}
		if err := cmd.Wait(); err != nil {
			t.Error("assignment custodian failed", err)
		}
	})
	var key [32]byte
	if response.SetReadDeadline(time.Now().Add(10*time.Second)) != nil {
		t.Fatal("cannot bound custodian startup")
	}
	if _, err = io.ReadFull(response, key[:]); err != nil || key == [32]byte{} {
		t.Fatal("missing custodian key", err)
	}
	return assignmentCustodySocket(socket), key
}

func readAssignmentBootstrap(r io.Reader) (assignmentCustodyProof, error) {
	// Only one canonical record is accepted, with EOF before any challenge.
	raw, err := io.ReadAll(io.LimitReader(r, 8193))
	var p assignmentCustodyProof
	if err != nil || len(raw) > 8192 || json.Unmarshal(raw, &p) != nil {
		return assignmentCustodyProof{}, ErrConflict
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(raw, canonical) {
		return assignmentCustodyProof{}, ErrConflict
	}
	return p, nil
}

func TestAssignmentCustodyBootstrap(t *testing.T) {
	a := assignmentAnchorFixture(t)
	p, err := a.custodyProof([32]byte{99})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := readAssignmentBootstrap(bytes.NewReader(raw)); err != nil || got != p {
		t.Fatal("single bootstrap failed", err)
	}
	p.Anchor[0] ^= 1
	next, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, extra := range [][]byte{raw, next, bytes.Repeat([]byte(" "), 8193)} {
		if got, err := readAssignmentBootstrap(io.MultiReader(bytes.NewReader(raw), bytes.NewReader(extra))); err != ErrConflict || got != (assignmentCustodyProof{}) {
			t.Fatal("accepted additional custody provisioning")
		}
	}
}

func runAssignmentCustodian(t *testing.T) {
	p, err := readAssignmentBootstrap(os.Stdin)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv)
	socket := os.Getenv("SHAPEBOX_TEST_CUSTODY_SOCKET")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := os.Chmod(socket, 0600); err != nil {
		t.Fatal(err)
	}
	out := os.NewFile(3, "custodian-key")
	defer out.Close()
	if _, err := out.Write(pub); err != nil {
		t.Fatal(err)
	}
	seen := map[[32]byte]bool{}
	for len(seen) < assignmentIssuerRuns*assignmentCustodyReads {
		conn, err := l.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		respondAssignmentCustody(t, conn, p, priv, seen)
	}
}

func respondAssignmentCustody(t *testing.T, conn *net.UnixConn, p assignmentCustodyProof, priv ed25519.PrivateKey, seen map[[32]byte]bool) {
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(io.LimitReader(conn, 33))
	if err != nil || len(raw) != 32 {
		t.Fatal("invalid custody frame", err)
	}
	nonce := [32]byte(raw)
	if seen[nonce] {
		t.Fatal("duplicate custody challenge")
	}
	seen[nonce] = true
	// Sign a different digest on the last scope lookup after signing.
	// Keep the provisioned record intact for the next fresh issuer.
	reply := p
	if len(seen) == changedCustodyRun*assignmentCustodyReads {
		reply.Anchor[0] ^= 1
	}
	msg, err := reply.message(nonce, [32]byte(priv.Public().(ed25519.PublicKey)))
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(assignmentCustodyReply{reply, ed25519.Sign(priv, msg)})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Write(body); err != nil || n != len(body) {
		t.Fatal("custody response failed", err)
	}
}
