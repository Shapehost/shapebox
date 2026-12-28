//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The process fixture below bypasses jail and network setup. Keep its serial
// binding tied to the production boot sequence, before exec starts copying.
func TestPersistentConsoleBindingGuardBeforeSpawn(t *testing.T) {
	files := token.NewFileSet()
	src, err := parser.ParseFile(files, "persistent_linux.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"s.command.Stdout = s.serial",
		"s.command.Stderr = s.serial",
		"s.serial.tail = openConsoleTail(p.Workspace, id)",
		"e = startGuardedPersistentCommand(ctx, s.command, beforeSpawn, s.releaseUnspawned)",
	}
	// Only top-level assignments in the production function count. Comments,
	// unrelated functions and assignments inside conditionals cannot satisfy it.
	for _, decl := range src.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Name.Name != "startPersistentSessionGuardedBoot" {
			continue
		}
		for i, stmt := range fn.Body.List {
			assign, ok := stmt.(*ast.AssignStmt)
			if !ok {
				continue
			}
			var line strings.Builder
			if err := format.Node(&line, files, assign); err != nil {
				t.Fatal(err)
			}
			if line.String() == want[0] {
				if strings.HasPrefix(want[0], "s.serial.tail =") {
					var prior strings.Builder
					if i == 0 || format.Node(&prior, files, fn.Body.List[i-1]) != nil ||
						strings.Join(strings.Fields(prior.String()), " ") != "if e = ctx.Err(); e != nil { cgFile.Close() return nil, e }" {
						t.Fatal("check cancellation and close the cgroup descriptor immediately before console setup")
					}
				}
				want = want[1:]
				if len(want) == 0 {
					return
				}
			}
		}
		break
	}
	t.Fatalf("missing or reordered %s", want[0])
}

// Exercise the post-spawn cancellation path with an owned shell child.
// The startup inspection failure is injected. No VMM, jail, network or
// production diagnostics directory is used.
func TestPersistentConsoleAfterCanceledLaunch(t *testing.T) {
	m := persistentFixture(t)
	root := consoleTailRoot(t)
	const owner = tailRuntime
	m.p.Workspace = filepath.Join(m.p.Workspace, "fleet", owner)
	if err := os.MkdirAll(m.p.Workspace, 0700); err != nil {
		t.Fatal(err)
	}
	sources, _ := smokeSourcePair(t)
	m.p.RootFS, m.p.DataDisk = sources.RootFS, sources.DataDisk
	initial := historyFixture(t, m, false)
	lock, err := persistentProfileLock(m.p)
	if err != nil {
		t.Fatal(err)
	}
	m.lock = lock
	defer m.releaseLock()

	// A previous runtime of the same owner and the same runtime name under
	// another owner must both survive rotation and replay untouched.
	peers := []*consoleTail{
		openConsoleTail(m.p.Workspace, strings.Repeat("a", 32)),
		openConsoleTail(fleetWorkspace(tailOwner), testID),
	}
	for _, peer := range peers {
		if peer == nil {
			t.Fatal("missing peer console")
		}
		peer.write([]byte("peer\n"))
	}

	work := t.TempDir()
	for _, file := range []string{"root.ext4", "data.ext4"} {
		if err := os.WriteFile(filepath.Join(work, file), []byte(file), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := &persistentSession{
		p: m.p, id: testID, work: work, jail: work, pidfd: -1, jailfd: -1,
		cg: filepath.Join(work, "absent-cgroup"), ns: filepath.Join(work, "absent-netns"),
		serial: &serialBound{},
	}
	s.command = exec.Command("/bin/sh", "-c", `printf 'M2-start\n'; printf 'M2-end\033\001\\\n' >&2; exec /bin/sleep 60`)
	s.command.Env = []string{}
	s.command.Stdout, s.command.Stderr = s.serial, s.serial
	s.command.WaitDelay = time.Second
	s.serial.tail = openConsoleTail(s.p.Workspace, s.id)
	if s.serial.tail == nil {
		t.Fatal("console unavailable")
	}
	// Fill one file exactly so the first post-spawn byte forces rotation
	// regardless of the pipe reader's chunk size.
	prior := bytes.Repeat([]byte("p"), 32<<10)
	if n, err := s.serial.Write(prior); err != nil || n != len(prior) {
		t.Fatal(n, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := startGuardedPersistentCommand(ctx, s.command, nil); err != nil {
		t.Fatal(err)
	}
	s.done = make(chan error, 1)
	defer func() {
		if !s.processExited {
			_ = s.command.Process.Kill()
			s.beginOwnedWait()
			if !s.observeOwnedExit(5 * time.Second) {
				t.Error("could not reap test child")
			}
		}
		if s.pidfd >= 0 {
			_ = unix.Close(s.pidfd)
		}
	}()
	s.pidfd, err = unix.PidfdOpen(s.command.Process.Pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	m.session, m.active = s, initial

	path := filepath.Join(root, owner, testID+".log")
	marker := []byte("M2-start\n" + `M2-end\x1b\x01\x5c` + "\n")
	deadline := time.Now().Add(10 * time.Second)
	for {
		raw, err := os.ReadFile(path)
		if err == nil && bytes.Equal(raw, marker) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("marker missing, bytes=%d read_error=%v", len(raw), err)
		}
		time.Sleep(time.Millisecond)
	}
	if exited, err := s.pidfdExited(); err != nil || exited {
		t.Fatal("child did not stay live until cancellation", err)
	}
	canceledAt := time.Now()
	cancel()
	terminal, err := m.failedLiveLaunchLocked(ctx.Err())
	elapsed := time.Since(canceledAt)
	if !errors.Is(err, context.Canceled) || !terminal.ValidObservation() || terminal.State != "stopped" || terminal.StartedSuccessfully() || terminal.Shutdown != nil {
		t.Fatal("missing failed-start terminal", err)
	}
	if !s.processExited || s.command.ProcessState == nil || !s.forceSignalRequested || s.pidfd != -1 || !s.stopped || m.lock != nil || m.session != nil {
		t.Fatal("child or ownership not settled")
	}
	replay, err := m.Start(t.Context(), testID, initial.CommandSHA256)
	if err != nil || !reflect.DeepEqual(replay, terminal) || m.session != nil {
		t.Fatal("terminal replay changed", err)
	}
	for _, suffix := range []string{".intent.json", ".stop-intent.json", ".stopped.json"} {
		raw, err := os.ReadFile(filepath.Join(m.p.Workspace, "persistent", testID+suffix))
		if err != nil || bytes.Contains(raw, []byte("M2-")) {
			t.Fatal("missing journal or marker leaked", suffix, err)
		}
	}
	for _, peer := range peers {
		if readTail(t, peer.path) != "peer\n" {
			t.Fatal("unrelated tail changed")
		}
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 3 {
		t.Fatal("expected peer and two runtime files", err)
	}
	for name, want := range map[string][]byte{path: marker, path + ".1": prior} {
		st, err := os.Lstat(name)
		if err != nil || st.Mode() != 0600 || st.Size() != int64(len(want)) {
			t.Fatal("wrong tail mode or size", err)
		}
		raw, err := os.ReadFile(name)
		if err != nil || !bytes.Equal(raw, want) {
			t.Fatal("wrong runtime tail", err)
		}
	}
	t.Logf("synthetic cancellation to cleanup=%s files=2 bytes=%d marker_sha256=%x", elapsed, len(marker)+len(prior), sha256.Sum256(marker))
}
