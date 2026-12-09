package main

import (
	"io"
	"path/filepath"
	"strings"
	"testing"
)

// SNP-06/SNP-13 S1 and S5: shapebox user publication-holder validates its flags before
// opening a profile, so no request is sent for an invalid command.
func TestUserPublicationHolderFlags(t *testing.T) {
	hash := strings.Repeat("a", 64)
	id := strings.Repeat("1", 32)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"publication-holder"}, "usage: shapebox user publication-holder"},
		{[]string{"publication-holder", "rotate"}, "unsupported publication-holder command"},
		{[]string{"publication-holder", "list", "--role", "collector"}, "takes only --node"},
		{[]string{"publication-holder", "grant", "--node", "n", "--role", "collector", "--rotation-due"}, "requires --node ID and --role"},
		{[]string{"publication-holder", "rotated", "--holder", id}, "rotated requires --holder ID and --confirm"},
		{[]string{"publication-holder", "rotated", "--holder", id, "--confirm", strings.Repeat("2", 32)}, "rotated requires --holder ID and --confirm"},
		{[]string{"publication-holder", "rotated", "--holder", id, "--confirm", id, "--rotation-due"}, "rotated requires --holder ID and --confirm"},
		{[]string{"publication-holder", "rotated", "--holder", id, "--confirm", id, "--node", "n"}, "rotated requires --holder ID and --confirm"},
		{[]string{"publication-holder", "revoke", "--holder", id, "--confirm", id, "--rotation-due"}, "revoke requires --holder ID and --confirm"},
		{[]string{"publication-holder", "list", "--holder", id}, "takes only --node"},
		{[]string{"publication-holder", "list", "extra"}, "invalid publication-holder list flags"},
		{[]string{"publication-holder", "grant", "--role", "collector"}, "requires --node ID and --role"},
		{[]string{"publication-holder", "grant", "--node", "n"}, "requires --node ID and --role"},
		{[]string{"publication-holder", "grant", "--node", "n", "--role", "owner"}, "requires --node ID and --role"},
		{[]string{"publication-holder", "grant", "--node", "n", "--role", "collector", "--holder", id}, "requires --node ID and --role"},
		{[]string{"publication-holder", "grant", "--node", "n", "--role", "collector", "--backend-id", "lab"}, "or none of them"},
		{[]string{"publication-holder", "grant", "--node", "n", "--role", "collector", "--backend-id", "lab", "--backend-config-sha256", strings.ToUpper(hash), "--backend-scope", "local"}, "or none of them"},
		{[]string{"publication-holder", "grant", "--node", "n", "--role", "collector", "--backend-id", "bad id", "--backend-config-sha256", hash, "--backend-scope", "local"}, "or none of them"},
		{[]string{"publication-holder", "grant", "--node", "n", "--role", "collector", "--backend-id", "lab", "--backend-config-sha256", hash, "--backend-scope", "remote"}, "or none of them"},
		{[]string{"publication-holder", "revoke", "--holder", id}, "requires --holder ID and --confirm"},
		{[]string{"publication-holder", "revoke", "--holder", id, "--confirm", strings.Repeat("2", 32)}, "requires --holder ID and --confirm"},
		{[]string{"publication-holder", "revoke", "--holder", "short", "--confirm", "short"}, "requires --holder ID and --confirm"},
		{[]string{"publication-holder", "revoke", "--holder", id, "--confirm", id, "--node", "n"}, "requires --holder ID and --confirm"},
	} {
		e := userPublicationHolderCommand(c.args, io.Discard)
		if e == nil || !strings.Contains(e.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, e, c.want)
		}
	}
	// Valid flags reach the profile, which is missing here.
	dir := t.TempDir()
	for _, args := range [][]string{
		{"publication-holder", "list"},
		{"publication-holder", "list", "--node", "n"},
		{"publication-holder", "list", "--rotation-due"},
		{"publication-holder", "list", "--node", "n", "--rotation-due"},
		{"publication-holder", "rotated", "--holder", id, "--confirm", id},
		{"publication-holder", "grant", "--node", "n", "--role", "publisher"},
		{"publication-holder", "grant", "--node", "n", "--role", "collector", "--backend-id", "lab", "--backend-config-sha256", hash, "--backend-scope", "independent_unqualified"},
		{"publication-holder", "revoke", "--holder", id, "--confirm", id},
	} {
		e := userPublicationHolderCommand(append(args, "--state-dir", filepath.Join(dir, "profile"), "--origin", "https://control.example.test"), io.Discard)
		if e == nil || strings.Contains(e.Error(), "publication-holder") {
			t.Errorf("%v: %v, want a profile error", args, e)
		}
	}
	// The command is dispatched from shapebox user.
	if e := userCommandInput([]string{"publication-holder"}, strings.NewReader(""), io.Discard); e == nil || !strings.Contains(e.Error(), "usage: shapebox user publication-holder") {
		t.Fatal("not dispatched", e)
	}
}
