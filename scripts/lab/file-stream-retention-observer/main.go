//go:build linux

// Lab-only read-only observer. No file-stream release or clock mutation.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"github.com/ccycv/agents-cloud/internal/config"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestexec"
	"github.com/ccycv/agents-cloud/internal/guestfilestream"
	"github.com/ccycv/agents-cloud/internal/localhelper"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var invalid = errors.New("retention observation failed")

type input struct {
	Command    guestfilestream.Command    `json:"command"`
	Descriptor guestfilestream.Descriptor `json:"descriptor"`
}
type output struct {
	Version       int             `json:"version"`
	TransferID    string          `json:"transfer_id"`
	CommandSHA256 string          `json:"command_sha256"`
	ObservedAt    string          `json:"observed_at"`
	Payload       map[string]any  `json:"payload"`
	Prepared      json.RawMessage `json:"prepared,omitempty"`
	Released      json.RawMessage `json:"released,omitempty"`
}

const inspection = `set -eu
p=/data/.agents-cloud-file-stream/$1
[ -d "$p" ] && [ ! -L "$p" ]
date -u +%Y-%m-%dT%H:%M:%S.%NZ
if [ -e "$p/payload" ]; then [ -f "$p/payload" ] && [ ! -L "$p/payload" ]; stat -c '%d %i %s %h %u %a' "$p/payload"; else printf 'absent\n'; fi
for f in prepared.json released.json; do
 if [ -e "$p/$f" ]; then [ -f "$p/$f" ] && [ ! -L "$p/$f" ]; [ "$(stat -c %s "$p/$f")" -le 6000 ]; tr -d '\n' < "$p/$f"; printf '\n'; else printf 'null\n'; fi
done`

func strict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return invalid
	}
	return nil
}
func parse(b []byte, in input) (output, error) {
	out := output{Version: 1, TransferID: in.Command.TransferID}
	out.CommandSHA256, _ = in.Command.SHA256()
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) != 4 {
		return out, invalid
	}
	if _, e := time.Parse(time.RFC3339Nano, lines[0]); e != nil {
		return out, invalid
	}
	out.ObservedAt = lines[0]
	out.Payload = map[string]any{"present": false}
	if lines[1] != "absent" {
		fields := strings.Fields(lines[1])
		if len(fields) != 6 {
			return out, invalid
		}
		n := make([]uint64, 6)
		for i, f := range fields {
			v, e := strconv.ParseUint(f, 10, 64)
			if e != nil {
				return out, invalid
			}
			n[i] = v
		}
		if n[2] > uint64(guestfilestream.MaxFileBytes) || n[3] != 1 || n[4] != 0 || n[5] != 600 {
			return out, invalid
		}
		out.Payload = map[string]any{"present": true, "dev": n[0], "inode": n[1], "size": n[2]}
	}
	for i, target := range []*json.RawMessage{&out.Prepared, &out.Released} {
		if !json.Valid([]byte(lines[i+2])) {
			return out, invalid
		}
		if lines[i+2] != "null" {
			var record struct {
				Command  guestfilestream.Command `json:"command"`
				Identity *struct {
					Device uint64 `json:"device"`
					Inode  uint64 `json:"inode"`
				} `json:"identity,omitempty"`
				Descriptor *guestfilestream.Descriptor `json:"descriptor,omitempty"`
				Receipt    *guestfilestream.Receipt    `json:"receipt,omitempty"`
			}
			if strict([]byte(lines[i+2]), &record) != nil || record.Command != in.Command || record.Descriptor == nil || *record.Descriptor != in.Descriptor {
				return out, invalid
			}
			if i == 0 {
				if record.Receipt != nil || record.Identity != nil {
					return out, invalid
				}
			} else {
				if record.Identity != nil || record.Receipt == nil || !record.Receipt.ValidFor(in.Command) || record.Receipt.State != "released" {
					return out, invalid
				}
				h, _ := in.Descriptor.SHA256()
				if record.Receipt.DescriptorSHA256 != h {
					return out, invalid
				}
			}
			*target = json.RawMessage(lines[i+2])
		}
	}
	return out, nil
}
func protectedFile(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return invalid
	}
	for current := path; ; current = filepath.Dir(current) {
		st, e := os.Lstat(current)
		if e != nil || st.Mode()&os.ModeSymlink != 0 {
			return invalid
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok || sys.Uid != 0 || st.Mode().Perm()&0022 != 0 {
			return invalid
		}
		if current == path && (!st.Mode().IsRegular() || st.Mode().Perm() != 0600 || sys.Nlink != 1 || st.Size() > 16384) {
			return invalid
		}
		if current == "/" {
			break
		}
	}
	return nil
}

// The observer is installed separately from root-private fixture artifacts.
func installedExecutable() (string, error) {
	binary, e := os.Executable()
	if e != nil {
		return "", invalid
	}
	const root = "/opt/agents-cloud-lab-observers/"
	if !strings.HasPrefix(binary, root) || filepath.Clean(binary) != binary {
		return "", invalid
	}
	parts := strings.Split(strings.TrimPrefix(binary, root), "/")
	if len(parts) != 2 || parts[1] != "file-stream-retention-observer" || len(parts[0]) != 64 {
		return "", invalid
	}
	for path := binary; ; path = filepath.Dir(path) {
		st, e := os.Lstat(path)
		if e != nil {
			return "", invalid
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != 0 || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm() != 0755 {
			return "", invalid
		}
		if path == binary {
			if !st.Mode().IsRegular() || owner.Nlink != 1 {
				return "", invalid
			}
		} else if !st.IsDir() {
			return "", invalid
		}
		if path == "/" {
			break
		}
	}
	f, e := os.Open(binary)
	if e != nil {
		return "", invalid
	}
	defer f.Close()
	running, e := os.Stat("/proc/self/exe")
	if e != nil {
		return "", invalid
	}
	opened, e := f.Stat()
	if e != nil || !os.SameFile(running, opened) {
		return "", invalid
	}
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil || hex.EncodeToString(h.Sum(nil)) != parts[0] {
		return "", invalid
	}
	return binary, nil
}

func run() error {
	inputPath := flag.String("input", "", "protected exact transfer input")
	keyPath := flag.String("key-file", "", "existing fixture signing key")
	child := flag.Bool("child", false, "internal unprivileged observer")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if *child {
		if os.Geteuid() != 61002 || os.Getegid() != 61002 {
			return invalid
		}
		var q localhelper.RuntimeExecRequest
		b, e := io.ReadAll(io.LimitReader(os.Stdin, 32769))
		if e != nil || len(b) > 32768 || strict(b, &q) != nil || len(q.Command.Argv) != 5 || q.Command.Argv[0] != "/bin/sh" || q.Command.Argv[1] != "-c" || q.Command.Argv[2] != inspection {
			return invalid
		}
		r, e := localhelper.RuntimeExec(ctx, "/run/agents-cloud-helper/helper.sock", q)
		if e != nil || r.ValidateFor(q.Command) != nil || r.Status != "completed" || r.ExitCode == nil || *r.ExitCode != 0 || r.TimedOut || r.Canceled || r.Truncated || len(r.Stderr) != 0 {
			return invalid
		}
		_, e = os.Stdout.Write(r.Stdout)
		return e
	}
	if os.Geteuid() != 0 {
		return invalid
	}
	uuid, e := os.ReadFile("/sys/class/dmi/id/product_uuid")
	if e != nil || strings.ToLower(strings.TrimSpace(string(uuid))) != "7d884427-4524-4109-a73b-fc847229a72d" {
		return invalid
	}
	if protectedFile(*inputPath) != nil || protectedFile(*keyPath) != nil {
		return invalid
	}
	raw, e := config.ReadSecret(*inputPath)
	if e != nil || len(raw) > 16384 {
		return invalid
	}
	var in input
	if strict(raw, &in) != nil || in.Command.Validate() != nil || in.Command.Action != "get" || !in.Descriptor.ValidFor(in.Command) {
		return invalid
	}
	signer, e := executiongrant.LoadSigner(*keyPath)
	if e != nil {
		return invalid
	}
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	r := in.Command.Runtime
	now := time.Now().UTC()
	q := guestexec.Command{Version: 1, ExecID: hex.EncodeToString(nonce[:]), ProjectID: r.ProjectID, MachineID: r.MachineID, AssignmentID: r.AssignmentID, StartOperationID: r.StartOperationID, StartCommandSHA256: r.StartCommandSHA256, NodeID: r.NodeID, NodeGenerationSHA256: r.NodeGenerationSHA256, MachineGeneration: r.MachineGeneration, AssignmentEpoch: r.AssignmentEpoch, Argv: []string{"/bin/sh", "-c", inspection, "sh", in.Command.TransferID}, Cwd: "/", TimeoutMS: 10000, MaxOutputBytes: 16384, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	hash, e := q.SHA256()
	if e != nil {
		return e
	}
	g, e := signer.SignExec(hash, q.NodeID, q.NodeGenerationSHA256, q.StartOperationID, q.ExecID, now)
	if e != nil {
		return e
	}
	wire, _ := json.Marshal(localhelper.RuntimeExecRequest{Command: q, Grant: g})
	binary, e := installedExecutable()
	if e != nil {
		return e
	}
	cmd := exec.CommandContext(ctx, binary, "--child")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 61002, Gid: 61002, Groups: []uint32{}}}
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Stdin = bytes.NewReader(wire)
	var result bytes.Buffer
	cmd.Stdout = &result
	if e = cmd.Run(); e != nil || result.Len() > 16384 {
		return invalid
	}
	out, e := parse(result.Bytes(), in)
	if e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
func main() {
	if run() != nil {
		os.Stderr.WriteString("retention observer failed\n")
		os.Exit(1)
	}
}
