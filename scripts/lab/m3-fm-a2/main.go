//go:build integration && (darwin || linux)

// One disposable A2 administrator rehearsal. No listening socket, password
// input, automatic retries or installation discovery.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/a2lab"
)

type plan struct {
	Scope       string    `json:"scope"`
	Expires     time.Time `json:"expires_at"`
	Admin       string    `json:"admin_id"`
	CLIHash     string    `json:"cli_sha256"`
	CAHash      string    `json:"ca_sha256"`
	RemoveName  string    `json:"remove_request"`
	RestoreName string    `json:"restore_request"`
	Request     request   `json:"request"`
}

var (
	hexID   = regexp.MustCompile("^[0-9a-f]{32}$")
	digest  = regexp.MustCompile("^[0-9a-f]{64}$")
	label   = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
	refused = errors.New("A2 administrator check refused")
)

func originOK(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || "https://"+u.Host != raw || strings.ToLower(raw) != raw || len(u.Hostname()) > 253 {
		return false
	}
	if port := u.Port(); port != "" {
		n, e := strconv.ParseUint(port, 10, 16)
		if e != nil || n == 0 || n == 443 || strconv.FormatUint(n, 10) != port {
			return false
		}
	} else if strings.HasSuffix(raw, ":") {
		return false
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil {
		return ip.String() == u.Hostname()
	}
	for _, s := range strings.Split(u.Hostname(), ".") {
		if !label.MatchString(s) {
			return false
		}
	}
	return true
}

func (p plan) valid(now time.Time) bool {
	r := p.Request
	if p.Scope != "disposable-membership-rehearsal-v1" || p.Expires.Before(now.Add(3*time.Minute)) || p.Expires.After(now.Add(30*time.Minute)) ||
		!digest.MatchString(p.CLIHash) || !digest.MatchString(p.CAHash) || p.CLIHash == p.CAHash ||
		!originOK(r.Origin) || r.Generation < 1 || r.Generation > 1<<53-1 || r.ClockErrorMS < 0 || r.ClockErrorMS > 1000 || r.role() == "" {
		return false
	}
	seen := map[string]bool{}
	for _, id := range []string{p.Admin, p.RemoveName, p.RestoreName, r.User, r.Project, r.Machine, r.Receipt} {
		if !hexID.MatchString(id) || seen[id] || id == strings.Repeat("0", 32) {
			return false
		}
		seen[id] = true
	}
	return true
}

// CLI session prints a sorted, indented summary with no cookies or CSRF.
// Discard even that summary locally after matching the administrator.
func (p plan) actor(ctx context.Context, cli a2lab.Command) bool {
	raw, err := cli(ctx, "session", nil)
	var s struct {
		Expires time.Time `json:"expires_at"`
		User    struct {
			Email string `json:"email"`
			ID    string `json:"id"`
			Admin bool   `json:"platform_admin"`
		} `json:"user"`
	}
	if err != nil || ctx.Err() != nil || json.Unmarshal(raw, &s) != nil || s.User.ID != p.Admin || !s.User.Admin || s.User.Email == "" ||
		!s.Expires.After(p.Expires) {
		return false
	}
	want, err := json.MarshalIndent(s, "", "  ")
	return err == nil && bytes.Equal(raw, append(want, '\n'))
}

func private(path string, mode os.FileMode) (os.FileInfo, bool) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode() != mode {
		return nil, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return info, ok && st.Uid == uint32(os.Geteuid()) && (info.IsDir() || st.Nlink == 1)
}

func pinned(path, hash string, mode os.FileMode, limit int64, copyTo io.Writer) bool {
	expected, ok := private(path, mode)
	if !ok || expected.Size() < 1 || expected.Size() > limit || !digest.MatchString(hash) {
		return false
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !os.SameFile(info, expected) {
		return false
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(copyTo, h), io.LimitReader(file, limit+1))
	return err == nil && n == expected.Size() && hex.EncodeToString(h.Sum(nil)) == hash
}

type limitedOutput struct{ data bytes.Buffer }

func (out *limitedOutput) Write(b []byte) (int, error) {
	if len(b) > 1<<20-out.data.Len() {
		return 0, refused
	}
	return out.data.Write(b)
}

func (p plan) administrator(root string, state os.FileInfo) a2lab.Command {
	exe, ca, profile := filepath.Join(root, "shapebox"), filepath.Join(root, "ca.pem"), filepath.Join(root, "admin")
	return func(parent context.Context, action string, input []byte, args ...string) ([]byte, error) {
		step, cancel := context.WithTimeout(parent, 6*time.Second)
		defer cancel()
		current, ok := private(profile, os.ModeDir|0700)
		if !ok || !os.SameFile(state, current) || step.Err() != nil ||
			!pinned(exe, p.CLIHash, 0700, 256<<20, io.Discard) || !pinned(ca, p.CAHash, 0600, 1<<20, io.Discard) {
			return nil, refused
		}
		flags := []string{"user", action, "--origin", p.Request.Origin, "--state-dir", profile, "--ca-file", ca}
		cmd := exec.CommandContext(step, exe, append(flags, args...)...)
		cmd.Dir = root
		cmd.Env = []string{"HOME=" + root}
		cmd.Stdin = bytes.NewReader(input)
		var out limitedOutput
		cmd.Stdout = &out
		cmd.Stderr = io.Discard
		cmd.WaitDelay = time.Second
		if cmd.Run() != nil || step.Err() != nil {
			return nil, refused
		}
		return out.data.Bytes(), nil
	}
}

func exclusive(root, name string, v any) bool {
	f, err := os.OpenFile(filepath.Join(root, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return false
	}
	wrote := json.NewEncoder(f).Encode(v) == nil && f.Sync() == nil
	if f.Close() != nil || !wrote {
		return false
	}
	d, err := os.Open(root)
	if err != nil {
		return false
	}
	defer d.Close()
	return d.Sync() == nil
}

func rehearse(ctx context.Context, conn net.Conn, root, pin string) bool {
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || !filepath.IsAbs(root) || resolved != root {
		return false
	}
	if _, ok := private(root, os.ModeDir|0700); !ok {
		return false
	}
	profile := filepath.Join(root, "admin")
	state, ok := private(profile, os.ModeDir|0700)
	if !ok {
		return false
	}
	var p plan
	var raw, compact bytes.Buffer
	if !pinned(filepath.Join(root, "plan.json"), pin, 0600, 4096, &raw) || json.Compact(&compact, raw.Bytes()) != nil ||
		json.Unmarshal(compact.Bytes(), &p) != nil || !p.valid(time.Now()) {
		return false
	}
	want, err := json.Marshal(p)
	if err != nil || !bytes.Equal(compact.Bytes(), want) {
		return false
	}
	for _, name := range []string{p.RemoveName, p.RestoreName} {
		if _, err := os.Lstat(filepath.Join(profile, "request-operator-"+name+".json")); !os.IsNotExist(err) {
			return false
		}
	}
	if _, err := os.Lstat(filepath.Join(root, "result.json")); !os.IsNotExist(err) {
		return false
	}
	if ctx.Err() != nil || !exclusive(root, "claimed.json", p) {
		return false
	}
	run, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	result := outcome{Plan: pin}
	result.Verified = p.exchange(run, conn, p.administrator(root, state), &result)
	return exclusive(root, "result.json", result) && result.Verified
}

func run() bool {
	if len(os.Args) != 3 {
		return false
	}
	fd := os.NewFile(3, "private browser channel")
	if fd == nil {
		return false
	}
	c, err := net.FileConn(fd)
	fd.Close()
	if err != nil {
		return false
	}
	defer c.Close()
	if _, ok := c.(*net.UnixConn); !ok || c.LocalAddr().Network() != "unix" {
		return false
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	return rehearse(ctx, c, os.Args[1], os.Args[2])
}

func main() {
	if !run() {
		fmt.Fprintln(os.Stderr, "A2 incomplete. Check the private claim, CLI requests and restoration before continuing.")
		os.Exit(1)
	}
}
