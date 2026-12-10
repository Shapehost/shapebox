package checkpoint

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func sourceProof(m Manifest) ExitProof {
	return ExitProof{Runtime: RuntimeIdentity{OperationID: m.Source.StartOperationID, CommandSHA256: m.Source.StartCommandSHA256, HostBootID: m.Compatibility.HostBootID, PID: 100, StartTicks: 123, CgroupDevice: 1, CgroupInode: 42}, ReceiptSHA256: strings.Repeat("e", 64), ExitedAt: m.CreatedAt.Add(time.Second)}
}
func resumeIdentity(m Manifest) ResumeIdentity {
	return ResumeIdentity{OperationID: strings.Repeat("f", 32), CommandSHA256: strings.Repeat("1", 64), MachineGeneration: m.Source.Generation + 1, AssignmentID: strings.Repeat("2", 32), AssignmentEpoch: 1, NodeGenerationSHA256: m.Source.NodeGenerationSHA256}
}
func TestOwnershipSingleUseAndMemoryPin(t *testing.T) {
	s, root, m, src := storeFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	r := resumeIdentity(m)
	if _, e := s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.ClaimResume(ctx, m.CheckpointID, pin, r, m.Compatibility); e == nil {
		t.Fatal("claim before source exit")
	}
	if _, e := s.Retire(ctx, m.CheckpointID, pin); e == nil {
		t.Fatal("retired before source exit")
	}
	proof := sourceProof(m)
	wrong := proof
	wrong.Runtime.StartTicks = 0
	if _, e := s.RecordSourceExit(ctx, m.CheckpointID, pin, wrong); e == nil {
		t.Fatal("invalid process identity")
	}
	if _, e := s.RecordSourceExit(ctx, m.CheckpointID, pin, proof); e != nil {
		t.Fatal(e)
	}
	changed := m.Compatibility
	changed.HostBootID = "12345678-1234-1234-1234-123456789abe"
	if _, _, e := s.ClaimResume(ctx, m.CheckpointID, pin, r, changed); e == nil {
		t.Fatal("changed host accepted")
	}
	if _, fresh, e := s.ClaimResume(ctx, m.CheckpointID, pin, r, m.Compatibility); e != nil || !fresh {
		t.Fatal("first claim", e)
	}
	if _, e := s.Retire(ctx, m.CheckpointID, pin); !errors.Is(e, ErrBusy) {
		t.Fatal("claimed memory released", e)
	}
	other, e := Open(root, testOwner())
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	if _, fresh, e := other.ClaimResume(ctx, m.CheckpointID, pin, r, m.Compatibility); e != nil || fresh {
		t.Fatal("reopen authorized relaunch", e)
	}
	r2 := r
	r2.OperationID = strings.Repeat("3", 32)
	if _, _, e := other.ClaimResume(ctx, m.CheckpointID, pin, r2, m.Compatibility); e == nil {
		t.Fatal("second successor")
	}
	run := RuntimeIdentity{OperationID: r.OperationID, CommandSHA256: r.CommandSHA256, HostBootID: m.Compatibility.HostBootID, PID: 101, StartTicks: 124, CgroupDevice: 1, CgroupInode: 43}
	if _, e := s.RecordResumeRunning(ctx, m.CheckpointID, pin, r, run); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Retire(ctx, m.CheckpointID, pin); !errors.Is(e, ErrBusy) {
		t.Fatal("running memory released")
	}
	exit := ExitProof{Runtime: run, ReceiptSHA256: strings.Repeat("4", 64), ExitedAt: proof.ExitedAt.Add(time.Second)}
	bad := exit
	bad.Runtime.StartTicks++
	if _, e := s.RecordResumeExit(ctx, m.CheckpointID, pin, r, bad); e == nil {
		t.Fatal("foreign runtime exit")
	}
	if _, e := s.RecordResumeExit(ctx, m.CheckpointID, pin, r, exit); e != nil {
		t.Fatal(e)
	}
	if _, e := s.RecordResumeRunning(ctx, m.CheckpointID, pin, r, run); e == nil {
		t.Fatal("resurrected runtime")
	}
	if o, e := s.Retire(ctx, m.CheckpointID, pin); e != nil || o.Phase != "retired" {
		t.Fatal("retirement", e)
	}
	if _, _, e := s.ClaimResume(ctx, m.CheckpointID, pin, r, m.Compatibility); e == nil {
		t.Fatal("retired replay")
	}
	if _, e := os.Stat(filepath.Join(root, m.CheckpointID, MemoryFileName)); e != nil {
		t.Fatal("retirement unexpectedly deleted backing")
	}
}

func TestOwnershipConcurrentStoresOneSuccessor(t *testing.T) {
	s, root, m, src := storeFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	if _, e := s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	if _, e := s.RecordSourceExit(ctx, m.CheckpointID, pin, sourceProof(m)); e != nil {
		t.Fatal(e)
	}
	other, e := Open(root, testOwner())
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	var wg sync.WaitGroup
	fresh := make(chan bool, 2)
	errs := make(chan error, 2)
	for _, store := range []*Store{s, other} {
		wg.Add(1)
		go func(s *Store) {
			defer wg.Done()
			_, f, e := s.ClaimResume(ctx, m.CheckpointID, pin, resumeIdentity(m), m.Compatibility)
			fresh <- f
			errs <- e
		}(store)
	}
	wg.Wait()
	close(fresh)
	close(errs)
	n := 0
	for f := range fresh {
		if f {
			n++
		}
	}
	for e := range errs {
		if e != nil {
			t.Fatal(e)
		}
	}
	if n != 1 {
		t.Fatal("fresh claims", n)
	}
}

// This child deliberately does not Close the store. The parent kills it after
// the fsync-backed claim to test recovery after a process interruption.
func TestOwnershipProcessChild(t *testing.T) {
	root := os.Getenv("SHAPEBOX_CHECKPOINT_PROCESS_ROOT")
	if root == "" {
		t.Skip("parent subprocess only")
	}
	if !filepath.IsAbs(root) || !strings.HasPrefix(filepath.Base(root), ".checkpoint-test-") {
		t.Fatal("invalid owned fixture")
	}
	s, e := Open(root, testOwner())
	if e != nil {
		t.Fatal(e)
	}
	m, e := s.Verify(context.Background(), os.Getenv("SHAPEBOX_CHECKPOINT_ID"), os.Getenv("SHAPEBOX_CHECKPOINT_PIN"))
	if e != nil {
		t.Fatal(e)
	}
	if _, fresh, e := s.ClaimResume(context.Background(), m.CheckpointID, m.SHA256(), resumeIdentity(m), m.Compatibility); e != nil || !fresh {
		t.Fatal("claim", e)
	}
	fmt.Println("CLAIM_DURABLE")
	select {}
}
func TestOwnershipSurvivesClaimProcessKill(t *testing.T) {
	s, root, m, src := storeFixture(t)
	ctx := context.Background()
	pin := m.SHA256()
	if _, e := s.Publish(ctx, m, src); e != nil {
		t.Fatal(e)
	}
	if _, e := s.RecordSourceExit(ctx, m.CheckpointID, pin, sourceProof(m)); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestOwnershipProcessChild$")
	cmd.Env = append(os.Environ(), "SHAPEBOX_CHECKPOINT_PROCESS_ROOT="+root, "SHAPEBOX_CHECKPOINT_ID="+m.CheckpointID, "SHAPEBOX_CHECKPOINT_PIN="+pin)
	stdout, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	cmd.Stderr = os.Stderr
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	line, e := bufio.NewReader(stdout).ReadString('\n')
	if e != nil || line != "CLAIM_DURABLE\n" {
		cmd.Process.Kill()
		cmd.Wait()
		t.Fatal("durable boundary", e)
	}
	if e = cmd.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	if e = cmd.Wait(); e == nil {
		t.Fatal("child unexpectedly succeeded")
	}
	if o, fresh, e := s.ClaimResume(context.Background(), m.CheckpointID, pin, resumeIdentity(m), m.Compatibility); e != nil || fresh || o.Phase != "resume_claimed" {
		t.Fatal("crashed claim relaunched", e)
	}
	if _, e = s.Retire(context.Background(), m.CheckpointID, pin); !errors.Is(e, ErrBusy) {
		t.Fatal("ambiguous claimed pin released")
	}
}
