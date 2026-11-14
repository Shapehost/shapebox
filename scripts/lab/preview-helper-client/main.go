//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"github.com/ccycv/agents-cloud/internal/config"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestpreview"
	"github.com/ccycv/agents-cloud/internal/localhelper"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var invalid = errors.New("preview proof failed")

type diagnostic struct {
	Code       string    `json:"code"`
	ObservedAt time.Time `json:"observed_at,omitempty"`
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
	Bytes      int       `json:"bytes,omitempty"`
}

func (d diagnostic) Error() string { return d.Code }
func holdError(code string, expiry time.Time, n int) error {
	return diagnostic{Code: code, ObservedAt: time.Now().UTC(), ExpiresAt: expiry, Bytes: n}
}

const socket = "/run/agents-cloud-helper/helper.sock"

type input struct {
	Mode      string                  `json:"mode"`
	Discovery *guestpreview.Discovery `json:"discovery,omitempty"`
	Identity  *guestpreview.Identity  `json:"identity,omitempty"`
}
type envelope struct {
	Input      input
	Open       guestpreview.Open
	Renew      guestpreview.Renew
	Grant      executiongrant.Grant
	RenewGrant executiongrant.Grant
}

func strict(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return invalid
	}
	return nil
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
	if len(parts) != 2 || parts[1] != "preview-helper-client" || len(parts[0]) != 64 {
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

func prepare(in input, s *executiongrant.Signer, now time.Time) (envelope, error) {
	w := envelope{Input: in}
	var e error
	if in.Mode == "discover" {
		if in.Discovery == nil || in.Identity != nil || in.Discovery.Port != 8080 {
			return w, invalid
		}
		w.Grant, e = s.SignPreviewDiscovery(*in.Discovery, now)
		return w, e
	}
	if in.Identity == nil || in.Discovery != nil || in.Identity.Validate() != nil || in.Identity.Port != 8080 {
		return w, invalid
	}
	i := *in.Identity
	switch in.Mode {
	case "http", "lease", "hold", "reject-stale":
	case "reject-port":
		i.Port = 8081
	case "reject-epoch":
		i.AgentEpoch = strings.Repeat("0", 32)
		if i.AgentEpoch == in.Identity.AgentEpoch {
			i.AgentEpoch = strings.Repeat("1", 32)
		}
	case "reject-start":
		i.StartCommandSHA256 = strings.Repeat("0", 64)
		if i.StartCommandSHA256 == in.Identity.StartCommandSHA256 {
			i.StartCommandSHA256 = strings.Repeat("1", 64)
		}
	default:
		return w, invalid
	}
	w.Open = guestpreview.Open{Version: 1, Identity: i, ExpiresAt: now.Add(20 * time.Second)}
	if in.Mode == "hold" {
		w.Open.ExpiresAt = now.Add(30 * time.Second)
	}
	if in.Mode == "lease" {
		w.Open.ExpiresAt = now.Add(10 * time.Second)
		w.Renew = guestpreview.Renew{Version: 1, Identity: i, ExpiresAt: now.Add(20 * time.Second)}
		w.RenewGrant, e = s.SignPreviewRenew(w.Renew, now)
		if e != nil {
			return w, e
		}
	}
	w.Grant, e = s.SignPreviewOpen(w.Open, now)
	return w, e
}
func negative(ctx context.Context, w envelope) (map[string]any, error) {
	raw, _ := json.Marshal(struct {
		Open  guestpreview.Open    `json:"open"`
		Grant executiongrant.Grant `json:"grant"`
	}{w.Open, w.Grant})
	c, e := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if e != nil {
		return nil, invalid
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	r, _ := http.NewRequest("POST", "http://helper/v1/linux-runtime/preview/open", bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "agents-cloud-preview-v1")
	if r.Write(c) != nil {
		return nil, invalid
	}
	response, e := http.ReadResponse(bufio.NewReader(c), r)
	if e != nil {
		return nil, invalid
	}
	defer response.Body.Close()
	if response.StatusCode != 403 && response.StatusCode != 409 {
		return nil, invalid
	}
	return map[string]any{"mode": w.Input.Mode, "rejected": true, "status": response.StatusCode}, nil
}
func child(ctx context.Context, w envelope) (any, error) {
	if w.Input.Mode == "discover" {
		if w.Input.Discovery == nil {
			return nil, invalid
		}
		return localhelper.PreviewDiscover(ctx, socket, *w.Input.Discovery, w.Grant)
	}
	if strings.HasPrefix(w.Input.Mode, "reject-") {
		return negative(ctx, w)
	}
	c, e := localhelper.PreviewOpen(ctx, socket, w.Open, w.Grant)
	if e != nil {
		return nil, invalid
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	path := "/"
	if w.Input.Mode == "lease" || w.Input.Mode == "hold" {
		path = "/stream"
	}
	req, _ := http.NewRequest("GET", "http://preview"+path, nil)
	req.Close = true
	if req.Write(c) != nil {
		return nil, invalid
	}
	response, e := http.ReadResponse(bufio.NewReader(c), req)
	if e != nil || response.StatusCode != 200 {
		return nil, invalid
	}
	defer response.Body.Close()
	if w.Input.Mode == "http" {
		body, e := io.ReadAll(io.LimitReader(response.Body, 65537))
		if e != nil || len(body) > 65536 {
			return nil, invalid
		}
		h := sha256.Sum256(body)
		return map[string]any{"mode": "http", "status": 200, "bytes": len(body), "sha256": hex.EncodeToString(h[:])}, nil
	}
	if w.Input.Mode == "hold" {
		c.SetDeadline(w.Open.ExpiresAt.Add(time.Second))
		hash, _ := w.Open.SHA256()
		if json.NewEncoder(os.Stdout).Encode(map[string]any{"stage": "opened", "mode": "hold", "request_sha256": hash, "expires_at": w.Open.ExpiresAt, "observed_at": time.Now().UTC()}) != nil {
			return nil, invalid
		}
		var total int
		buffer := make([]byte, 1024)
		for {
			n, err := response.Body.Read(buffer)
			total += n
			if total > 65536 {
				return nil, holdError("hold_byte_limit", w.Open.ExpiresAt, total)
			}
			if err != nil {
				closed := time.Now().UTC()
				var timeout net.Error
				if errors.As(err, &timeout) && timeout.Timeout() {
					return nil, holdError("hold_read_timeout", w.Open.ExpiresAt, total)
				}
				if !closed.Before(w.Open.ExpiresAt) {
					return nil, holdError("hold_after_expiry", w.Open.ExpiresAt, total)
				}
				if total == 0 {
					return nil, holdError("hold_empty", w.Open.ExpiresAt, total)
				}
				return map[string]any{"stage": "closed", "mode": "hold", "request_sha256": hash, "expires_at": w.Open.ExpiresAt, "observed_at": closed, "bytes": total, "closed_before_expiry": true}, nil
			}
		}
	}
	if w.Input.Mode != "lease" {
		return nil, invalid
	}
	c.SetDeadline(w.Renew.ExpiresAt.Add(2 * time.Second))
	if localhelper.PreviewRenew(ctx, socket, w.Renew, w.RenewGrant) != nil {
		return nil, invalid
	}
	buf := make([]byte, 1024)
	after := false
	var total int
	for {
		n, e := response.Body.Read(buf)
		if n > 0 {
			total += n
			if time.Now().After(w.Open.ExpiresAt) {
				after = true
			}
			if total > 65536 {
				return nil, invalid
			}
		}
		if e != nil {
			var timeout net.Error
			if errors.As(e, &timeout) && timeout.Timeout() {
				return nil, invalid
			}
			if !after || time.Now().Before(w.Renew.ExpiresAt) || time.Now().After(w.Renew.ExpiresAt.Add(2*time.Second)) {
				return nil, invalid
			}
			return map[string]any{"mode": "lease", "data_after_initial_expiry": true, "closed_after_renewed_expiry": true, "bytes": total}, nil
		}
	}
}
func run() error {
	p := flag.String("input", "", "protected proof input")
	k := flag.String("key-file", "", "existing fixture key")
	isChild := flag.Bool("child", false, "internal peer")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	if *isChild {
		if os.Geteuid() != 61002 || os.Getegid() != 61002 {
			return invalid
		}
		raw, e := io.ReadAll(io.LimitReader(os.Stdin, 16385))
		var w envelope
		if e != nil || len(raw) > 16384 || strict(raw, &w) != nil {
			return invalid
		}
		out, e := child(ctx, w)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(out)
	}
	if os.Geteuid() != 0 {
		return invalid
	}
	uuid, e := os.ReadFile("/sys/class/dmi/id/product_uuid")
	if e != nil || strings.ToLower(strings.TrimSpace(string(uuid))) != "7d884427-4524-4109-a73b-fc847229a72d" {
		return invalid
	}
	if protectedFile(*p) != nil || protectedFile(*k) != nil {
		return invalid
	}
	raw, e := config.ReadSecret(*p)
	var in input
	if e != nil || strict(raw, &in) != nil {
		return invalid
	}
	signer, e := executiongrant.LoadSigner(*k)
	if e != nil {
		return invalid
	}
	w, e := prepare(in, signer, time.Now().UTC())
	if e != nil {
		return invalid
	}
	wire, _ := json.Marshal(w)
	binary, e := installedExecutable()
	if e != nil {
		return e
	}
	cmd := exec.CommandContext(ctx, binary, "--child")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 61002, Gid: 61002, Groups: []uint32{}}}
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Stderr = os.Stderr
	cmd.Stdin = bytes.NewReader(wire)
	if in.Mode == "hold" {
		pipe, e := cmd.StdoutPipe()
		if e != nil {
			return invalid
		}
		if cmd.Start() != nil {
			return invalid
		}
		defer func() {
			if cmd.Process != nil {
				cmd.Process.Kill()
				cmd.Wait()
			}
		}()
		if e = forwardHold(pipe, os.Stdout, w); e != nil {
			return e
		}
		if cmd.Wait() != nil {
			return diagnostic{Code: "hold_child_exit"}
		}
		return nil
	}
	var result bytes.Buffer
	cmd.Stdout = &result
	if cmd.Run() != nil || result.Len() > 16384 || !json.Valid(result.Bytes()) {
		return invalid
	}
	_, e = os.Stdout.Write(result.Bytes())
	return e
}
func main() {
	if err := run(); err != nil {
		d := diagnostic{Code: "proof_failed"}
		var known diagnostic
		if errors.As(err, &known) {
			d = known
		}
		json.NewEncoder(os.Stderr).Encode(d)
		os.Exit(1)
	}
}

// Only two bounded validated metadata records cross the privileged parent output.
func forwardHold(r io.Reader, out io.Writer, w envelope) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 1024), 4096)
	hash, _ := w.Open.SHA256()
	var opened time.Time
	for _, stage := range []string{"opened", "closed"} {
		if !scanner.Scan() {
			return diagnostic{Code: "hold_event_invalid"}
		}
		var event struct {
			Stage              string    `json:"stage"`
			Mode               string    `json:"mode"`
			RequestSHA256      string    `json:"request_sha256"`
			ExpiresAt          time.Time `json:"expires_at"`
			ObservedAt         time.Time `json:"observed_at"`
			Bytes              int       `json:"bytes,omitempty"`
			ClosedBeforeExpiry bool      `json:"closed_before_expiry,omitempty"`
		}
		if strict(scanner.Bytes(), &event) != nil || event.Stage != stage || event.Mode != "hold" || event.RequestSHA256 != hash || !event.ExpiresAt.Equal(w.Open.ExpiresAt) || event.ObservedAt.IsZero() || !event.ObservedAt.Before(event.ExpiresAt) {
			return diagnostic{Code: "hold_event_invalid"}
		}
		if stage == "opened" {
			opened = event.ObservedAt
		}
		if event.ObservedAt.Before(opened) {
			return diagnostic{Code: "hold_event_invalid"}
		}
		if stage == "closed" && (!event.ClosedBeforeExpiry || event.Bytes < 1 || event.Bytes > 65536) {
			return diagnostic{Code: "hold_event_invalid"}
		}
		if _, e := out.Write(append(append([]byte{}, scanner.Bytes()...), '\n')); e != nil {
			return e
		}
	}
	if scanner.Scan() || scanner.Err() != nil {
		return diagnostic{Code: "hold_event_invalid"}
	}
	return nil
}
