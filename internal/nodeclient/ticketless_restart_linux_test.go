//go:build linux

package nodeclient

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// Exercise the real persisted-state path without a control plane. The ticket
// is absent before any enrollment check. Do not start background workers.
func TestTicketlessRestartRetainsEnrolledIdentity(t *testing.T) {
	ca := newTrustCA(t)
	n := newTrustNode(t, ca.pem, ca)
	n.cfg.ExpectedNodeID = trustNodeID
	if err := os.Remove(n.cfg.TicketFile); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(n.cfg.StateDirectory, "identity.json")
	original := readFile(t, path)
	defer clear(original)
	for range 2 {
		c := n.open(t)
		err := c.EnsureEnrolled(t.Context())
		c.Close()
		if err != nil {
			t.Fatal("ticketless restart failed", err)
		}
		after := readFile(t, path)
		same := bytes.Equal(after, original)
		clear(after)
		if !same {
			t.Fatal("restart changed persisted identity")
		}
	}
	n.cfg.ExpectedNodeID = "00000000000000000000000000000000"
	if c, err := Open(n.cfg); err == nil {
		c.Close()
		t.Fatal("foreign identity accepted")
	}
	n.cfg.ExpectedNodeID = trustNodeID
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	c := n.open(t)
	defer c.Close()
	if err := c.EnsureEnrolled(t.Context()); !os.IsNotExist(err) {
		t.Fatal("missing identity bypassed missing credential")
	}
}
