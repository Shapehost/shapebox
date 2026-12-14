package main

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
)

// OPS-05 K3: shapebox node trust-stage checks its flags before it reads the
// node, and refuses a node without an installed identity.
func TestNodeTrustStageFlags(t *testing.T) {
	dir := t.TempDir()
	caPEM, _, err := nodepki.CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "new-ca.pem")
	if err = os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{"--node-ca-file", filepath.Join(dir, "node-ca.pem"), "--state-dir", filepath.Join(dir, "state")}
	spki := strings.Repeat("ab", 32)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"extra"}, "usage: shapebox node trust-stage"},
		{[]string{"--step", "stage", "--ca-cert", caFile}, "requires --node-ca-file and --state-dir"},
		{append([]string{"--step", "rewrite"}, base...), "--step must be stage, demote, drop or unstage"},
		{append([]string{"--step", "stage"}, base...), "--step stage requires --ca-cert"},
		{append([]string{"--step", "stage", "--ca-cert", caFile, "--spki-sha256", spki}, base...), "takes no --spki-sha256"},
		{append([]string{"--step", "stage", "--ca-cert", filepath.Join(dir, "missing")}, base...), "cannot read the CA certificate"},
		{append([]string{"--step", "demote"}, base...), "--step demote requires --spki-sha256"},
		{append([]string{"--step", "drop", "--spki-sha256", spki, "--ca-cert", caFile}, base...), "takes no --ca-cert"},
		{append([]string{"--step", "unstage", "--spki-sha256", spki}, base...), "--step unstage takes no"},
		{append([]string{"--step", "unstage", "--apply"}, base...), "--apply and --to-sha256 go together"},
		{append([]string{"--step", "unstage", "--to-sha256", spki}, base...), "--apply and --to-sha256 go together"},
	} {
		err := nodeTrustStage(c.args, io.Discard)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
	// Valid flags reach the node, which has no state here.
	if err = os.Mkdir(filepath.Join(dir, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "node-ca.pem"), caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	want := "installed node identity required"
	if runtime.GOOS != "linux" {
		// Without Linux openat2 the journal refuses the pinned state
		// directory before trust-stage can check for identity.json.
		want = "agent state directory must be a private directory"
	}
	if err = run(append([]string{"node", "trust-stage", "--step", "stage", "--ca-cert", caFile}, base...), io.Discard); err == nil || err.Error() != want {
		t.Fatalf("node without identity: %v, want %q", err, want)
	}
}
