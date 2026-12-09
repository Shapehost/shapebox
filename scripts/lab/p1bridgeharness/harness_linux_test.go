//go:build linux

// Package p1bridgeharness runs the fault matrix P1 payload
// (scripts/lab/m3_fault_psvn/p1-guest-parser.sh) against the REAL guest
// file-stream bridge and engine (internal/guestfilestreambridge,
// internal/guestfilestream) on a temporary data directory, behind a Unix socket
// that answers the Firecracker vsock CONNECT handshake. The payload runs past
// its host checks on a relocated root (fake /etc, /sys, /proc, /run), exactly as
// on lab02 but with no VM. It needs bash and python3; it is skipped without them.
package p1bridgeharness

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/guestfilestreambridge"
)

const (
	run   = "lw2-20261201-h1"
	vm    = "cccccccccccccccccccccccccccccccc"
	boot  = "d7a1d856-0f6c-4926-9782-064907e41b68"
	guest = "0b3b1c55-2a4f-4c5e-9d0e-1f2a3b4c5d6e"
	epoch = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
)

var hostPath = regexp.MustCompile(`([\s'"(<])/(etc|sys|proc|run)/`)

func write(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(path, []byte(content), mode); e != nil {
		t.Fatal(e)
	}
}

// serve answers "CONNECT 1026\n" with "OK <port>\n" and hands the connection to the bridge.
func serve(ctx context.Context, l net.Listener, b *guestfilestreambridge.Bridge) {
	for {
		c, e := l.Accept()
		if e != nil {
			return
		}
		go func(c net.Conn) {
			c.SetDeadline(time.Now().Add(5 * time.Second))
			line := make([]byte, 0, 16)
			one := make([]byte, 1)
			for len(line) < 64 {
				if _, e := c.Read(one); e != nil {
					c.Close()
					return
				}
				line = append(line, one[0])
				if one[0] == '\n' {
					break
				}
			}
			if string(line) != "CONNECT 1026\n" {
				c.Close()
				return
			}
			c.Write([]byte("OK 1073741824\n"))
			c.SetDeadline(time.Time{})
			b.ServeConn(ctx, c)
		}(c)
	}
}

func TestP1PayloadAgainstTheRealGuestBridge(t *testing.T) {
	for _, tool := range []string{"bash", "python3"} {
		if _, e := exec.LookPath(tool); e != nil {
			t.Skip(tool + " unavailable")
		}
	}
	dir, e := os.MkdirTemp("/tmp", "p1h")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	root, bin, data := filepath.Join(dir, "r"), filepath.Join(dir, "b"), filepath.Join(dir, "data")
	if e = os.Mkdir(data, 0700); e != nil {
		t.Fatal(e)
	}
	write(t, filepath.Join(root, "etc/hostname"), "agents-cloud-m0-02\n", 0644)
	write(t, filepath.Join(root, "sys/class/dmi/id/product_uuid"), "CB9D447F-5FC1-4E42-9358-4DB0D7925D83\n", 0644)
	write(t, filepath.Join(root, "proc/sys/kernel/random/boot_id"), boot+"\n", 0644)
	write(t, filepath.Join(root, "sys/fs/cgroup/system.slice/agents-cloud-helper.service/persistent", vm, "cgroup.procs"), "4242\n", 0644)
	write(t, filepath.Join(root, "proc/4242/comm"), "firecracker\n", 0644)
	write(t, filepath.Join(bin, "id"), "#!/bin/sh\necho 0\n", 0755)
	sock := filepath.Join(root, "proc/4242/root/vsock.sock")
	if e = os.MkdirAll(filepath.Dir(sock), 0700); e != nil {
		t.Fatal(e)
	}

	provider := func(context.Context) (string, string, error) { return guest, epoch, nil }
	engine, e := guestfilestream.NewEngine(data, provider)
	if e != nil {
		t.Fatal(e)
	}
	bridge, e := guestfilestreambridge.New(engine, provider)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l, e := net.Listen("unix", sock)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	go serve(ctx, l, bridge)

	raw, e := os.ReadFile("../m3_fault_psvn/p1-guest-parser.sh")
	if e != nil {
		t.Fatal(e)
	}
	payload := hostPath.ReplaceAllString(string(raw), "${1}"+root+"/${2}/")
	header := "BOOT_ID=" + boot + "\nRUN=" + run + "\nVM=" + vm + "\nLAB_CONFIRM=--lab-confirm=p1:" + vm + ":" + run + "\n"
	cmdCtx, stop := context.WithTimeout(ctx, 5*time.Minute)
	defer stop()
	cmd := exec.CommandContext(cmdCtx, "bash", "-c", header+payload)
	cmd.Env = []string{"PATH=" + bin + ":/usr/local/bin:/usr/bin:/bin", "LC_ALL=C", "HOME=" + dir}
	out, _ := cmd.Output()
	code := cmd.ProcessState.ExitCode()
	var doc struct {
		Verdict    string           `json:"verdict"`
		CasesOK    int              `json:"cases_ok"`
		CasesTotal int              `json:"cases_total"`
		Control    map[string]any   `json:"control"`
		Cases      []map[string]any `json:"cases"`
	}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	sc.Buffer(make([]byte, 1<<16), 1<<20)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "{") {
			if e = json.Unmarshal(sc.Bytes(), &doc); e != nil {
				t.Fatal(e)
			}
		}
	}
	for _, c := range doc.Cases {
		b, _ := json.Marshal(c)
		t.Log(string(b))
	}
	if code != 0 || doc.Verdict != "guest_refused" || doc.CasesOK != 16 || doc.CasesTotal != 16 {
		t.Fatalf("exit %d verdict %q %d/%d control %v\n%s", code, doc.Verdict, doc.CasesOK, doc.CasesTotal, doc.Control, out)
	}
	// Only the control upload was published (the engine's workspace is
	// <root>/workspace, so /data/workspace in a guest); no malformed upload left a file.
	workspace := filepath.Join(data, "workspace")
	entries, e := os.ReadDir(workspace)
	if e != nil {
		t.Fatal(e)
	}
	published := []string{}
	for _, v := range entries {
		if strings.HasPrefix(v.Name(), "lw2-p1-") {
			published = append(published, v.Name())
		}
	}
	if len(published) != 1 || published[0] != "lw2-p1-h1-control" {
		t.Fatal("published files", published)
	}
	st, e := os.Stat(filepath.Join(workspace, "lw2-p1-h1-control"))
	if e != nil || st.Size() != 2*65536+100 {
		t.Fatal("control file", e)
	}
}
