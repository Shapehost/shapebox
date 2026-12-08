//go:build linux

package main

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestObservationBindsPreparedAndReleasedEvidence(t *testing.T) {
	id := strings.Repeat("a", 32)
	hash := strings.Repeat("b", 64)
	now := time.Now().UTC()
	c := guestfilestream.Command{Version: 2, Runtime: guestfilestream.Runtime{GuestBootID: "11111111-1111-1111-1111-111111111111", AgentEpoch: id, ProjectID: id, MachineID: id, AssignmentID: id, StartOperationID: id, StartCommandSHA256: hash, NodeID: "node-a", NodeGenerationSHA256: hash, MachineGeneration: 1, AssignmentEpoch: 1}, TransferID: id, Action: "get", Name: "file", MaxBytes: 64, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	ch, _ := c.SHA256()
	d := guestfilestream.Descriptor{Version: 2, TransferID: id, CommandSHA256: ch, Size: 1, ContentSHA256: hash}
	in := input{c, d}
	prepared, _ := json.Marshal(map[string]any{"command": c, "descriptor": d})
	base := now.Format(time.RFC3339Nano) + "\n1 2 1 1 0 600\n" + string(prepared) + "\nnull\n"
	out, e := parse([]byte(base), in)
	if e != nil || out.Payload["present"] != true {
		t.Fatal("valid prepared rejected", e)
	}
	for _, bad := range []string{strings.Replace(base, "1 2 1 1 0 600", "1 2 1 2 0 600", 1), strings.Replace(base, id, strings.Repeat("c", 32), 1), strings.Replace(base, "null\n", "{}\n", 1)} {
		if _, e = parse([]byte(bad), in); e == nil {
			t.Fatal("invalid evidence accepted")
		}
	}
	dh, _ := d.SHA256()
	r := guestfilestream.Receipt{Version: 2, TransferID: id, CommandSHA256: ch, DescriptorSHA256: dh, State: "released", CompletedAt: now}
	released, _ := json.Marshal(map[string]any{"command": c, "descriptor": d, "receipt": r})
	if _, e = parse([]byte(now.Format(time.RFC3339Nano)+"\nabsent\n"+string(prepared)+"\n"+string(released)+"\n"), in); e != nil {
		t.Fatal(e)
	}
}

func TestDroppedChildExecutesOwnedPublicBinary(t *testing.T) {
	if os.Getenv("RETENTION_OBSERVER_CHILD_TEST") == "1" {
		if os.Geteuid() != 61002 || os.Getegid() != 61002 {
			os.Exit(12)
		}
		os.Stdout.WriteString("dropped-child-ok\n")
		os.Exit(0)
	}
	if os.Geteuid() != 0 {
		t.Skip("root required for real credential drop")
	}
	const parent = "/opt/agents-cloud-lab-observers"
	st, e := os.Lstat(parent)
	if e != nil {
		t.Skip("installed observer parent required")
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm() != 0755 || owner.Uid != 0 {
		t.Fatal("unsafe observer test parent")
	}
	directory, e := os.MkdirTemp(parent, "test-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(directory)
	if e = os.Chmod(directory, 0755); e != nil {
		t.Fatal(e)
	}
	self, e := os.Open("/proc/self/exe")
	if e != nil {
		t.Fatal(e)
	}
	defer self.Close()
	path := filepath.Join(directory, "observer-test")
	target, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0755)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = io.Copy(target, self); e != nil {
		target.Close()
		t.Fatal(e)
	}
	if e = target.Chmod(0755); e != nil {
		t.Fatal(e)
	}
	target.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, path, "-test.run=^TestDroppedChildExecutesOwnedPublicBinary$")
	child.Env = []string{"RETENTION_OBSERVER_CHILD_TEST=1"}
	child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 61002, Gid: 61002, Groups: []uint32{}}}
	raw, e := child.Output()
	if e != nil || string(raw) != "dropped-child-ok\n" {
		t.Fatalf("public child failed: %v", e)
	}
}
