package main

import (
	"bytes"
	"context"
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
	"strings"
	"syscall"
	"time"

	"github.com/coder/websocket"
)

const cookieName = "__Host-agents-cloud"

var codePattern = regexp.MustCompile(`^[a-z_]{1,64}$`)

type session struct {
	Version   int       `json:"version"`
	Origin    string    `json:"origin"`
	UserID    string    `json:"user_id"`
	Cookie    string    `json:"cookie"`
	CSRF      string    `json:"csrf"`
	ExpiresAt time.Time `json:"expires_at"`
}

// client holds one CLI profile's session in memory. It never takes the CLI
// state directory's lock and never writes to it, so a concurrent vmctl or
// browser use of the same profile is not disturbed.
type client struct {
	origin  string
	session session
	http    *http.Client
}

type apiError struct {
	Status int
	Code   string
}

func (e *apiError) Error() string { return "api refused" }

func validOrigin(origin string) error {
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Port() == "" {
		return errInvalid
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() || u.Host != net.JoinHostPort(u.Hostname(), u.Port()) || origin != "https://"+u.Host {
		return errInvalid
	}
	return nil
}

// protected reads a private regular file: absolute clean path, no group or
// world writable ancestor, mode 0600, owned by this user, one link, bounded.
func protected(path string, max int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errInvalid
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		st, e := os.Lstat(dir)
		if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0022 != 0 {
			return nil, errInvalid
		}
		if dir == "/" {
			break
		}
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, errInvalid
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, errInvalid
	}
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || raw.Uid != uint32(os.Geteuid()) || raw.Nlink != 1 || st.Size() > max {
		return nil, errInvalid
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, errInvalid
	}
	return b, nil
}

func decodeSession(b []byte, origin string, now time.Time) (session, error) {
	var s session
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&s) != nil || d.Decode(new(any)) != io.EOF || s.Version != 1 || s.Origin != origin || !hexID.MatchString(s.UserID) || s.Cookie == "" || s.CSRF == "" || !now.Before(s.ExpiresAt) {
		return session{}, errInvalid
	}
	return s, nil
}

func dial(o options) (*client, error) {
	raw, e := protected(filepath.Join(o.state, "session.json"), 16384)
	if e != nil {
		return nil, e
	}
	s, e := decodeSession(raw, o.origin, time.Now())
	if e != nil {
		return nil, e
	}
	pem, e := protected(o.ca, 1<<20)
	if e != nil {
		return nil, e
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errInvalid
	}
	return newClient(o.origin, s, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}), nil
}

func newClient(origin string, s session, t *tls.Config) *client {
	return &client{origin: origin, session: s, http: &http.Client{
		Timeout:       15 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: t, Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// call sends one authenticated request; any status other than want is an
// apiError carrying only the status and the typed code.
func (c *client) call(ctx context.Context, method, path string, body any, want int, out any) error {
	var reader io.Reader
	if body != nil {
		b, e := json.Marshal(body)
		if e != nil {
			return errInvalid
		}
		reader = bytes.NewReader(b)
	}
	r, e := http.NewRequestWithContext(ctx, method, c.origin+path, reader)
	if e != nil {
		return errInvalid
	}
	r.Header.Set("Origin", c.origin)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("X-CSRF-Token", c.session.CSRF)
	r.AddCookie(&http.Cookie{Name: cookieName, Value: c.session.Cookie})
	resp, e := c.http.Do(r)
	if e != nil {
		return fail("http_transport")
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if e != nil || len(b) > 65536 {
		return fail("http_response_bound")
	}
	if resp.StatusCode != want {
		var v struct {
			Error string `json:"error"`
		}
		code := "untyped"
		if json.Unmarshal(b, &v) == nil && codePattern.MatchString(v.Error) {
			code = v.Error
		}
		return &apiError{Status: resp.StatusCode, Code: code}
	}
	if out != nil && json.Unmarshal(b, out) != nil {
		return fail("http_response_invalid")
	}
	return nil
}

// closed is how a stream ended, from the client's side.
type closed struct {
	Code   int    // RFC 6455 close code; 0 when no close frame arrived
	Reason string // typed reason token; "" when none or not a token
	HTTP   int    // refusal before the upgrade; 0 after it
}

func (k closed) record() map[string]any {
	return map[string]any{"close_code": k.Code, "close_reason": k.Reason, "http_status": k.HTTP}
}

// classify turns a read or dial error into a closed value. A close frame's
// reason is kept only when it is a typed token.
func classify(e error, resp *http.Response) closed {
	var ce websocket.CloseError
	if errors.As(e, &ce) {
		reason := ce.Reason
		if !codePattern.MatchString(reason) {
			reason = ""
		}
		return closed{Code: int(ce.Code), Reason: reason}
	}
	if resp != nil && resp.StatusCode != http.StatusSwitchingProtocols {
		return closed{HTTP: resp.StatusCode}
	}
	return closed{}
}

// attach upgrades to path+"/attach" with one subprotocol and sends the ticket
// as the first message. A refusal before the upgrade returns its HTTP status.
func (c *client) attach(ctx context.Context, path, protocol, ticket string) (*websocket.Conn, closed, error) {
	short, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	h := http.Header{}
	h.Set("Origin", c.origin)
	h.Set("Cookie", (&http.Cookie{Name: cookieName, Value: c.session.Cookie}).String())
	hc := *c.http
	hc.Timeout = 0
	w, resp, e := websocket.Dial(short, "wss://"+strings.TrimPrefix(c.origin, "https://")+path+"/attach", &websocket.DialOptions{HTTPClient: &hc, HTTPHeader: h, Subprotocols: []string{protocol}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		k := classify(e, resp)
		if k.HTTP == 0 {
			return nil, k, fail("upgrade_failed")
		}
		return nil, k, nil
	}
	if w.Subprotocol() != protocol {
		w.CloseNow()
		return nil, closed{}, fail("subprotocol_differs")
	}
	w.SetReadLimit(1 << 20)
	b, _ := json.Marshal(map[string]string{"ticket": ticket})
	if e = w.Write(short, websocket.MessageText, b); e != nil {
		w.CloseNow()
		return nil, closed{}, fail("ticket_not_sent")
	}
	return w, closed{}, nil
}
