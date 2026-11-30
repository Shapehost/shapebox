// Package faultclient holds the strict input checks the lab-only M3 fault
// matrix clients share (S1 terminal-stress-client, V1 preview-hostile-client;
// docs/runbooks/m3-fault-drivers-p1-s1-v1-n1.md): the exact run, boot and
// confirmation values, the loopback HTTPS origin, the protected CLI session file
// written by `vmctl user login`, the pinned CA and the receipt written once.
// Secrets (the session cookie and CSRF token, tickets) stay in memory; nothing
// here prints or returns them in an error.
package faultclient

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"
)

// ErrInvalid is the only error text the clients print for a refused input.
var ErrInvalid = errors.New("refused: invalid fault client input")

var (
	identifier = regexp.MustCompile(`^[a-f0-9]{32}$`)
	runPattern = regexp.MustCompile(`^lw[23]-20[0-9]{6}-[a-z0-9]{1,12}$`)
	bootID     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// CookieName is the dashboard session cookie (internal/httpapi).
const CookieName = "__Host-agents-cloud"

// ID reports whether v is a 32-hex lowercase identifier.
func ID(v string) bool { return identifier.MatchString(v) }

// Scope is the exact run binding every client refuses without.
type Scope struct {
	Case, Target, Run, Boot, Confirm string
}

// Check refuses unless Run and Boot have their forms, Target is a 32-hex ID and
// Confirm (the value of --lab-confirm) is exactly <case>:<target>:<run>.
func (s Scope) Check() error {
	if !runPattern.MatchString(s.Run) || !bootID.MatchString(s.Boot) || !ID(s.Target) || s.Case == "" ||
		s.Confirm != s.Case+":"+s.Target+":"+s.Run {
		return ErrInvalid
	}
	return nil
}

// LoopbackOrigin parses an https://<loopback IP>:<port> origin with no path.
func LoopbackOrigin(origin string) (*url.URL, error) {
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Port() == "" {
		return nil, ErrInvalid
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return nil, ErrInvalid
	}
	return u, nil
}

// Protected reads a regular file of at most max bytes that only this user can
// read (mode 0600, one link, owner the effective UID), under directories no
// other user can write, without following symlinks.
func Protected(path string, max int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrInvalid
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		st, e := os.Lstat(dir)
		if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0022 != 0 {
			return nil, ErrInvalid
		}
		if dir == "/" {
			break
		}
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrInvalid
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, ErrInvalid
	}
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || raw.Uid != uint32(os.Geteuid()) || raw.Nlink != 1 || st.Size() > max {
		return nil, ErrInvalid
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, ErrInvalid
	}
	return b, nil
}

// Session is the CLI session file `vmctl user login` writes (internal/userclient).
type Session struct {
	Version   int       `json:"version"`
	Origin    string    `json:"origin"`
	UserID    string    `json:"user_id"`
	Cookie    string    `json:"cookie"`
	CSRF      string    `json:"csrf"`
	ExpiresAt time.Time `json:"expires_at"`
}

// LoadSession reads <stateDir>/session.json for exactly origin; it refuses an
// expired session or one for another origin.
func LoadSession(stateDir, origin string) (Session, error) {
	var s Session
	st, e := os.Lstat(stateDir)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 {
		return s, ErrInvalid
	}
	b, e := Protected(filepath.Join(stateDir, "session.json"), 16384)
	if e != nil {
		return s, e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&s) != nil || d.Decode(new(any)) != io.EOF || s.Version != 1 || s.Origin != origin || !ID(s.UserID) || s.Cookie == "" || s.CSRF == "" || !time.Now().Before(s.ExpiresAt) {
		return Session{}, ErrInvalid
	}
	return s, nil
}

// Roots loads a protected PEM CA file.
func Roots(caFile string) (*x509.CertPool, error) {
	pem, e := Protected(caFile, 1<<20)
	if e != nil {
		return nil, e
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, ErrInvalid
	}
	return pool, nil
}

// Client is an HTTPS client bound to one origin and one session.
type Client struct {
	Origin  string
	HTTP    *http.Client
	session Session
}

// NewClient builds a TLS 1.3 client for origin that trusts only roots.
func NewClient(origin string, roots *x509.CertPool, s Session) *Client {
	return &Client{Origin: origin, session: s, HTTP: &http.Client{Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}}}
}

// Authorize adds the session cookie, CSRF token and exact Origin to r.
func (c *Client) Authorize(r *http.Request) {
	r.Header.Set("Origin", c.Origin)
	r.Header.Set("X-CSRF-Token", c.session.CSRF)
	r.AddCookie(&http.Cookie{Name: CookieName, Value: c.session.Cookie})
}

// Header is the authorization a WebSocket dial carries.
func (c *Client) Header() http.Header {
	r, _ := http.NewRequest("GET", c.Origin, nil)
	c.Authorize(r)
	r.Header.Del("X-CSRF-Token")
	return r.Header
}

// JSON sends one request with an optional JSON body and decodes at most 64 KiB
// of JSON answer. It returns the status; the decoded body is only filled when
// the status equals want.
func (c *Client) JSON(method, path string, body any, want int, out any) (int, error) {
	var reader io.Reader
	if body != nil {
		b, e := json.Marshal(body)
		if e != nil {
			return 0, ErrInvalid
		}
		reader = bytes.NewReader(b)
	}
	r, e := http.NewRequest(method, c.Origin+path, reader)
	if e != nil {
		return 0, ErrInvalid
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	c.Authorize(r)
	resp, e := c.HTTP.Do(r)
	if e != nil {
		return 0, errors.New("request failed")
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if resp.StatusCode != want || out == nil {
		return resp.StatusCode, nil
	}
	if json.Unmarshal(raw, out) != nil {
		return resp.StatusCode, errors.New("invalid JSON answer")
	}
	return resp.StatusCode, nil
}

// WriteReceipt creates path once (O_EXCL, 0600) with v as indented JSON.
func WriteReceipt(path string, v any) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return ErrInvalid
	}
	b, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return ErrInvalid
	}
	defer f.Close()
	if _, e = f.Write(append(b, '\n')); e != nil {
		return e
	}
	return f.Sync()
}
