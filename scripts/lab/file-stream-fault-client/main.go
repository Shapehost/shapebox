// Lab-only fault client: transmit Commit, deliberately never read its reply.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/userclient"
)

var invalid = errors.New("fault client validation failed")
var identifier = regexp.MustCompile(`^[a-f0-9]{32}$`)

type session struct {
	Version   int       `json:"version"`
	Origin    string    `json:"origin"`
	UserID    string    `json:"user_id"`
	Cookie    string    `json:"cookie"`
	CSRF      string    `json:"csrf"`
	ExpiresAt time.Time `json:"expires_at"`
}

func protected(path string, max int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, invalid
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		st, e := os.Lstat(dir)
		if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return nil, invalid
		}
		if st.Mode().Perm()&0022 != 0 {
			return nil, invalid
		}
		if dir == "/" {
			break
		}
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, invalid
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, invalid
	}
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || raw.Uid != uint32(os.Geteuid()) || raw.Nlink != 1 || st.Size() > max {
		return nil, invalid
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, invalid
	}
	return b, nil
}
func loadSession(path, origin string) (session, error) {
	var s session
	b, e := protected(path, 16384)
	if e != nil {
		return s, e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&s) != nil || d.Decode(new(any)) != io.EOF || s.Version != 1 || s.Origin != origin || !identifier.MatchString(s.UserID) || s.Cookie == "" || s.CSRF == "" || !time.Now().Before(s.ExpiresAt) {
		return s, invalid
	}
	return s, nil
}
func sendCommit(w io.Writer, origin, path string, s session) error {
	r, e := http.NewRequest("POST", origin+path, bytes.NewReader([]byte("{}")))
	if e != nil {
		return invalid
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", origin)
	r.Header.Set("X-CSRF-Token", s.CSRF)
	r.AddCookie(&http.Cookie{Name: "__Host-shapebox", Value: s.Cookie})
	return r.Write(w)
}
func awaitClose(r io.Reader) error {
	line, e := bufio.NewReader(io.LimitReader(r, 7)).ReadString('\n')
	if e != nil || line != "close\n" {
		return invalid
	}
	return nil
}

func prepareUpload(ctx context.Context, c *userclient.Client, request, project, machine, id string) (userclient.FileTransfer, error) {
	// L2 must stream a fresh PUT. Persist its command and descriptor before
	// requesting a ticket so the CLI can verify the later committed replay.
	t, err := c.FileTransferAction(ctx, project, machine, id, "prepare")
	if err != nil || t.Phase != "allocated" || c.PinFileTransfer(request, project, machine, t) != nil {
		return userclient.FileTransfer{}, invalid
	}
	return t, nil
}

func run() error {
	origin := flag.String("origin", "", "TLS loopback origin")
	ca := flag.String("ca-file", "", "CA path")
	state := flag.String("state-dir", "", "existing CLI profile")
	project := flag.String("project", "", "project ID")
	machine := flag.String("machine", "", "machine ID")
	request := flag.String("request", "", "same vmctl request ID")
	input := flag.String("input", "", "private input file")
	name := flag.String("name", "", "guest basename")
	flag.Parse()
	u, e := url.Parse(*origin)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() || !identifier.MatchString(*project) || !identifier.MatchString(*machine) || !identifier.MatchString(*request) {
		return invalid
	}
	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()
	c, e := userclient.Open(userclient.Config{Origin: *origin, CAFile: *ca, StateDirectory: *state})
	if e != nil {
		return invalid
	}
	defer c.Close()
	// Private fixture input is intentionally small; keep the helper bounded without
	// borrowing production upload internals or creating a second payload transport.
	payload, e := protected(*input, 1<<20)
	if e != nil {
		return e
	}
	sum := sha256.Sum256(payload)
	transfer, e := c.CreateFileTransfer(ctx, *request, *project, *machine, userclient.FileTransferInput{Action: "put", Name: *name, Size: int64(len(payload)), ContentSHA256: hex.EncodeToString(sum[:])})
	if e != nil {
		return invalid
	}
	encoder := json.NewEncoder(os.Stdout)
	if e = encoder.Encode(map[string]any{"stage": "admitted", "transfer": transfer}); e != nil {
		return e
	}
	transfer, e = prepareUpload(ctx, c, *request, *project, *machine, transfer.ID)
	if e != nil {
		return invalid
	}
	status, e := c.StreamFileTransfer(ctx, *project, *machine, transfer, bytes.NewReader(payload), nil)
	if e != nil || status.State != "prepared" || !status.ValidFor(*transfer.Command) {
		return invalid
	}
	s, e := loadSession(filepath.Join(*state, "session.json"), *origin)
	if e != nil {
		return e
	}
	pem, e := os.ReadFile(*ca)
	if e != nil {
		return invalid
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return invalid
	}
	dialer := tls.Dialer{Config: &tls.Config{RootCAs: pool, ServerName: u.Hostname(), MinVersion: tls.VersionTLS13}}
	address := u.Host
	if u.Port() == "" {
		address = net.JoinHostPort(u.Hostname(), "443")
	}
	conn, e := dialer.DialContext(ctx, "tcp", address)
	if e != nil {
		return invalid
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(180 * time.Second))
	stop := context.AfterFunc(ctx, func() { conn.Close(); os.Stdin.Close() })
	defer stop()
	path := "/v1/projects/" + *project + "/machines/" + *machine + "/file-transfers/" + transfer.ID + "/commit"
	if e = sendCommit(conn, *origin, path, s); e != nil {
		return invalid
	}
	if e = encoder.Encode(map[string]any{"stage": "commit_sent", "transfer_id": transfer.ID, "descriptor": transfer.Descriptor, "command": transfer.Command}); e != nil {
		return e
	}
	// No Read method is called on conn. Parent independently observes CP commit.
	if awaitClose(os.Stdin) != nil {
		return invalid
	}
	if e = conn.Close(); e != nil {
		return e
	}
	return encoder.Encode(map[string]any{"stage": "closed_without_reply", "transfer_id": transfer.ID})
}
func main() {
	if run() != nil {
		os.Stderr.WriteString("file stream fault client failed\n")
		os.Exit(1)
	}
}
