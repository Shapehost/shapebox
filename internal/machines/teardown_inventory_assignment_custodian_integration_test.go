//go:build integration && unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

const (
	assignmentIssuerRuns   = 7
	assignmentCustodyReads = 5 // initial anchor and four scope checks
	changedCustodyRun      = 6
)

// This fixture trusts the publisher once. Only the two live challenge
// pipes are inherited by successive issuers. The key stays in the child.
type assignmentCustodyChannel struct {
	request, response *os.File
	key               [32]byte
}

type assignmentCustodyReply struct {
	Proof     assignmentCustodyProof
	Signature []byte
}

func startAssignmentCustodian(t *testing.T, proof assignmentCustodyProof) *assignmentCustodyChannel {
	t.Helper()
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
	pipe := func() (*os.File, *os.File) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close(); w.Close() })
		return r, w
	}
	inbound, request := pipe()
	response, outbound := pipe()
	cmd.ExtraFiles = []*os.File{inbound, outbound}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	inbound.Close()
	outbound.Close()
	t.Cleanup(func() {
		request.Close()
		if err := cmd.Wait(); err != nil {
			t.Error("assignment custodian failed", err)
		}
	})
	c := &assignmentCustodyChannel{request: request, response: response}
	if _, err = io.ReadFull(response, c.key[:]); err != nil || c.key == [32]byte{} {
		t.Fatal("missing custodian key")
	}
	return c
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
	in, out := os.NewFile(3, "custody-request"), os.NewFile(4, "custody-response")
	defer in.Close()
	defer out.Close()
	if _, err = out.Write(pub); err != nil {
		t.Fatal(err)
	}
	seen := map[[32]byte]bool{}
	for {
		var nonce [32]byte
		_, err := io.ReadFull(in, nonce[:])
		if err == io.EOF {
			break
		}
		if err != nil || seen[nonce] || len(seen) >= assignmentIssuerRuns*assignmentCustodyReads {
			t.Fatal("invalid custody challenge")
		}
		seen[nonce] = true
		// Sign a different digest on the last scope lookup after signing.
		// Keep the provisioned record intact for the next fresh issuer.
		reply := p
		if len(seen) == changedCustodyRun*assignmentCustodyReads {
			reply.Anchor[0] ^= 1
		}
		msg, err := reply.message(nonce, [32]byte(pub))
		if err != nil || json.NewEncoder(out).Encode(assignmentCustodyReply{reply, ed25519.Sign(priv, msg)}) != nil {
			t.Fatal("custody response failed")
		}
	}
	if len(seen) != assignmentIssuerRuns*assignmentCustodyReads {
		t.Fatal("expected five fresh custody challenges for each issuer", len(seen))
	}
}

func (c *assignmentCustodyChannel) fetch(ctx context.Context, nonce [32]byte) (assignmentCustodyProof, []byte, error) {
	var r assignmentCustodyReply
	if _, err := c.request.Write(nonce[:]); err != nil || json.NewDecoder(io.LimitReader(c.response, 8192)).Decode(&r) != nil || ctx.Err() != nil {
		return assignmentCustodyProof{}, nil, ErrConflict
	}
	return r.Proof, r.Signature, nil
}
