// Lab-only fixed malformed payload cases through the authenticated gateway.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"github.com/coder/websocket"
	"github.com/shapehost/shapebox/internal/userclient"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

var invalid = errors.New("integrity client failed")

type session struct {
	Version   int       `json:"version"`
	Origin    string    `json:"origin"`
	UserID    string    `json:"user_id"`
	Cookie    string    `json:"cookie"`
	CSRF      string    `json:"csrf"`
	ExpiresAt time.Time `json:"expires_at"`
}

func loadSession(path, origin string) (session, error) {
	var s session
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return s, invalid
	}
	for p := filepath.Dir(path); ; p = filepath.Dir(p) {
		st, e := os.Lstat(p)
		if e != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0022 != 0 {
			return s, invalid
		}
		if p == "/" {
			break
		}
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return s, invalid
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return s, invalid
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || owner.Uid != uint32(os.Geteuid()) || owner.Nlink != 1 {
		return s, invalid
	}
	b, e := io.ReadAll(io.LimitReader(f, 16385))
	if e != nil || len(b) > 16384 {
		return s, invalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&s) != nil || d.Decode(new(any)) != io.EOF || s.Version != 1 || s.Origin != origin || s.Cookie == "" || s.CSRF == "" || !time.Now().Before(s.ExpiresAt) {
		return s, invalid
	}
	return s, nil
}

type packet struct {
	Offset   uint64
	Declared uint32
	Data     []byte
}

func cases(name string) ([]packet, bool, error) {
	a := bytes.Repeat([]byte{'A'}, 65536)
	switch name {
	case "wrongdigest":
		return []packet{{0, 65536, bytes.Repeat([]byte{'B'}, 65536)}, {65536, 65536, a}, {131072, 0, nil}}, false, nil
	case "truncated":
		return []packet{{0, 65536, a[:32768]}}, true, nil
	case "missingterminal":
		return []packet{{0, 65536, a}, {65536, 65536, a}}, true, nil
	case "duplicateoffset":
		return []packet{{0, 65536, a}, {0, 0, nil}}, false, nil
	case "oversizedheader":
		return []packet{{0, 65537, nil}}, false, nil
	}
	return nil, false, invalid
}
func send(ctx context.Context, ws *websocket.Conn, packets []packet) error {
	for _, p := range packets {
		var h [12]byte
		binary.BigEndian.PutUint64(h[:8], p.Offset)
		binary.BigEndian.PutUint32(h[8:], p.Declared)
		if e := ws.Write(ctx, websocket.MessageBinary, h[:]); e != nil {
			return e
		}
		if len(p.Data) > 0 {
			if e := ws.Write(ctx, websocket.MessageBinary, p.Data); e != nil {
				return e
			}
		}
	}
	return nil
}

func prepareUpload(ctx context.Context, c *userclient.Client, request, project, machine, id string) (userclient.FileTransfer, error) {
	t, err := c.FileTransferAction(ctx, project, machine, id, "prepare")
	if err != nil || t.Phase != "allocated" {
		return userclient.FileTransfer{}, invalid
	}
	if err = c.PinFileTransfer(request, project, machine, t); err != nil {
		return userclient.FileTransfer{}, invalid
	}
	return t, nil
}

func run() error {
	mode := flag.String("case", "", "fixed integrity case")
	origin := flag.String("origin", "", "TLSloopback")
	ca := flag.String("ca-file", "", "CA")
	state := flag.String("state-dir", "", "profile")
	project := flag.String("project", "", "project")
	machine := flag.String("machine", "", "machine")
	request := flag.String("request", "", "request")
	name := flag.String("name", "", "name")
	flag.Parse()
	packets, disconnect, e := cases(*mode)
	if e != nil {
		return e
	}
	u, e := url.Parse(*origin)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() {
		return invalid
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	c, e := userclient.Open(userclient.Config{Origin: *origin, CAFile: *ca, StateDirectory: *state})
	if e != nil {
		return invalid
	}
	defer c.Close()
	sum := sha256.Sum256(bytes.Repeat([]byte{'A'}, 131072))
	t, e := c.CreateFileTransfer(ctx, *request, *project, *machine, userclient.FileTransferInput{Action: "put", Name: *name, Size: 131072, ContentSHA256: hex.EncodeToString(sum[:])})
	if e != nil {
		return invalid
	}
	out := json.NewEncoder(os.Stdout)
	if e = out.Encode(map[string]any{"stage": "admitted", "transfer": t}); e != nil {
		return e
	}
	t, e = prepareUpload(ctx, c, *request, *project, *machine, t.ID)
	if e != nil {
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
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}, CheckRedirect: func(*http.Request, []*http.Request) error { return invalid }}
	defer client.CloseIdleConnections()
	path := "/v1/projects/" + *project + "/machines/" + *machine + "/file-transfers/" + t.ID
	req, e := http.NewRequestWithContext(ctx, "POST", *origin+path+"/tickets", bytes.NewReader([]byte("{}")))
	if e != nil {
		return e
	}
	req.Header.Set("Origin", *origin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", s.CSRF)
	req.AddCookie(&http.Cookie{Name: "__Host-shapebox", Value: s.Cookie})
	response, e := client.Do(req)
	if e != nil {
		return invalid
	}
	b, e := io.ReadAll(io.LimitReader(response.Body, 16385))
	response.Body.Close()
	var ticket struct {
		Ticket    string    `json:"ticket"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if e != nil || response.StatusCode != 201 || len(b) > 16384 || json.Unmarshal(b, &ticket) != nil || ticket.Ticket == "" || !time.Now().Before(ticket.ExpiresAt) {
		return invalid
	}
	headers := http.Header{}
	headers.Set("Origin", *origin)
	headers.Set("Cookie", req.Header.Get("Cookie"))
	ws, _, e := websocket.Dial(ctx, "wss://"+u.Host+path+"/stream", &websocket.DialOptions{HTTPClient: client, HTTPHeader: headers, Subprotocols: []string{"shapebox-file-stream-v2"}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		return invalid
	}
	defer ws.CloseNow()
	if ws.Subprotocol() != "shapebox-file-stream-v2" {
		return invalid
	}
	hello, _ := json.Marshal(map[string]string{"ticket": ticket.Ticket})
	if e = ws.Write(ctx, websocket.MessageText, hello); e != nil {
		return invalid
	}
	if e = send(ctx, ws, packets); e != nil {
		return invalid
	}
	if e = out.Encode(map[string]any{"stage": "sent", "case": *mode, "transfer": t}); e != nil {
		return e
	}
	if disconnect {
		ws.CloseNow()
		return out.Encode(map[string]any{"stage": "local_disconnect", "transfer_id": t.ID, "case": *mode})
	}
	ws.SetReadLimit(16384)
	_, _, e = ws.Read(ctx)
	if e == nil || ctx.Err() != nil {
		return invalid
	}
	return out.Encode(map[string]any{"stage": "peer_closed", "transfer_id": t.ID, "case": *mode, "application_status_received": false})
}
func main() {
	if run() != nil {
		os.Stderr.WriteString("file stream integrity client failed\n")
		os.Exit(1)
	}
}
