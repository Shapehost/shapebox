// Lab-only partial PUT client. Sent bytes are not a guest acknowledgement.
package main

import (
	"bufio"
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
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"github.com/coder/websocket"
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/userclient"
	"golang.org/x/sys/unix"
)

var invalid = errors.New("warm file client failed")
var identifier = regexp.MustCompile(`^[a-f0-9]{32}$`)

const chunkBytes = 65536
const declaredBytes = 1 << 20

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

func boundedCA(path string) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, invalid
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if e != nil || len(b) > 1<<20 {
		return nil, invalid
	}
	return b, nil
}
func openStream(ctx context.Context, origin, ca, state, project, machine string, transfer userclient.FileTransfer) (*websocket.Conn, time.Time, error) {
	u, e := url.Parse(origin)
	if e != nil {
		return nil, time.Time{}, invalid
	}
	s, e := loadSession(filepath.Join(state, "session.json"), origin)
	if e != nil {
		return nil, time.Time{}, e
	}
	pem, e := boundedCA(ca)
	if e != nil {
		return nil, time.Time{}, invalid
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, time.Time{}, invalid
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}, CheckRedirect: func(*http.Request, []*http.Request) error { return invalid }}
	defer client.CloseIdleConnections()
	path := "/v1/projects/" + project + "/machines/" + machine + "/file-transfers/" + transfer.ID
	req, e := http.NewRequestWithContext(ctx, "POST", origin+path+"/tickets", bytes.NewReader([]byte("{}")))
	if e != nil {
		return nil, time.Time{}, e
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", s.CSRF)
	req.AddCookie(&http.Cookie{Name: "__Host-shapebox", Value: s.Cookie})
	response, e := client.Do(req)
	if e != nil {
		return nil, time.Time{}, invalid
	}
	b, e := io.ReadAll(io.LimitReader(response.Body, 16385))
	response.Body.Close()
	var ticket struct {
		Ticket    string    `json:"ticket"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if e != nil || response.StatusCode != 201 || len(b) > 16384 || json.Unmarshal(b, &ticket) != nil || ticket.Ticket == "" || !time.Now().Before(ticket.ExpiresAt) {
		return nil, time.Time{}, invalid
	}
	headers := http.Header{}
	headers.Set("Origin", origin)
	headers.Set("Cookie", req.Header.Get("Cookie"))
	ws, _, e := websocket.Dial(ctx, "wss://"+u.Host+path+"/stream", &websocket.DialOptions{HTTPClient: client, HTTPHeader: headers, Subprotocols: []string{"shapebox-file-stream-v2"}, CompressionMode: websocket.CompressionDisabled})
	if e != nil {
		return nil, time.Time{}, invalid
	}

	opened := time.Now()
	if ws.Subprotocol() != "shapebox-file-stream-v2" {
		ws.CloseNow()
		return nil, time.Time{}, invalid
	}
	hello, _ := json.Marshal(map[string]string{"ticket": ticket.Ticket})
	if e = ws.Write(ctx, websocket.MessageText, hello); e != nil {
		ws.CloseNow()
		return nil, time.Time{}, invalid
	}

	return ws, opened, nil
}

func payloadDigest() string {
	sum := sha256.Sum256(bytes.Repeat([]byte{'A'}, declaredBytes))
	return hex.EncodeToString(sum[:])
}

func partialFrame() []byte {
	frame := make([]byte, 12+chunkBytes)
	binary.BigEndian.PutUint32(frame[8:12], chunkBytes)
	for i := 12; i < len(frame); i++ {
		frame[i] = 'A'
	}
	return frame
}

// The file chunk includes a 12-byte header, so it cannot fit in one 64 KiB
// WebSocket message. Fragment transport messages without changing file framing.
func sendPartial(ctx context.Context, ws *websocket.Conn) error {
	frame := partialFrame()
	for len(frame) > 0 {
		n := min(len(frame), 32<<10)
		if err := ws.Write(ctx, websocket.MessageBinary, frame[:n]); err != nil {
			return err
		}
		frame = frame[n:]
	}
	return nil
}

func terminalRelease(ctx context.Context, c *userclient.Client, project, machine, id string, replay bool) (userclient.FileTransfer, error) {
	// Check the dedicated issuer's original partial PUT before asking the
	// server to release anything. Replay must never cancel a live transfer.
	before, e := c.FileTransferAction(ctx, project, machine, id, "")
	if e != nil || before.Command == nil || before.Input.Action != fs.ActionPut || before.Input.Size != declaredBytes || before.Input.ContentSHA256 != payloadDigest() {
		return userclient.FileTransfer{}, invalid
	}
	allocation := before
	if replay {
		if before.Phase != "released" || before.Descriptor != nil || before.Receipt == nil || before.Receipt.DescriptorSHA256 != "" {
			return userclient.FileTransfer{}, invalid
		}
		// An unfinished PUT's receipt omits the descriptor. Reconstruct the
		// original allocation expectation only for comparison with the saved
		// hashes. Never persist it or present it as a verified guest stage.
		allocation.Phase, allocation.Receipt = "allocated", nil
		allocation.Descriptor = &fs.Descriptor{
			Version: fs.Version, TransferID: id, CommandSHA256: before.Receipt.CommandSHA256,
			Size: before.Input.Size, ContentSHA256: before.Input.ContentSHA256,
		}
	}
	if allocation.Phase != "allocated" || c.VerifyPinnedFileTransfer(project, machine, allocation) != nil {
		return userclient.FileTransfer{}, invalid
	}
	t, e := retryRelease(ctx, func(call context.Context) (userclient.FileTransfer, error) {
		return c.FileTransferAction(call, project, machine, id, "release")
	})
	if e != nil || t.ID != id || t.Input != before.Input || t.Command == nil || *t.Command != *before.Command ||
		t.Phase != "released" || t.Descriptor != nil || t.Receipt == nil || t.Receipt.DescriptorSHA256 != "" ||
		(replay && *t.Receipt != *before.Receipt) {
		return userclient.FileTransfer{}, invalid
	}
	return t, nil
}

// Retry only an explicit busy/conflict response to the same idempotent release.
// A missing response is ambiguous and is never retried by this client.
func retryRelease(ctx context.Context, attempt func(context.Context) (userclient.FileTransfer, error)) (userclient.FileTransfer, error) {
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		result, err := attempt(call)
		if err == nil {
			return result, nil
		}
		var api *userclient.APIError
		if !errors.As(err, &api) || api.Status != 409 {
			return userclient.FileTransfer{}, invalid
		}
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-call.Done():
			timer.Stop()
			return userclient.FileTransfer{}, invalid
		case <-timer.C:
		}
	}
}

// Inherited stdin may not be registered with Go's poller, unlike os.Pipe.
// Closing that original File need not interrupt a blocked read. Own a duplicate
// nonblocking pipe descriptor so File.Close reliably cancels and joins reads.
func pollableControlInput(input *os.File) (*os.File, error) {
	st, err := input.Stat()
	if err != nil || st.Mode()&os.ModeNamedPipe == 0 {
		return nil, invalid
	}
	fd, err := unix.Dup(int(input.Fd()))
	if err != nil {
		return nil, invalid
	}
	unix.CloseOnExec(fd)
	if err = unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, invalid
	}
	f := os.NewFile(uintptr(fd), "warm-file-control")
	if f == nil {
		unix.Close(fd)
		return nil, invalid
	}
	return f, nil
}

// stdin is a private parent-owned pipe. Only these bounded control words are
// accepted; neither credentials nor payload bytes are read from it.
func readControls(r io.Reader, out chan<- string, done chan<- struct{}) {
	defer close(done)
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 16), 16)
	for i := 0; i < 2 && scanner.Scan(); i++ {
		line := scanner.Text()
		if line != "replay" && line != "cancel" {
			out <- "invalid"
			return
		}
		out <- line
	}
	out <- "invalid"
}
func hold(ctx context.Context, ws *websocket.Conn, opened time.Time, input io.ReadCloser, out *json.Encoder, transfer userclient.FileTransfer, replayID string, release func(string) (userclient.FileTransfer, error)) error {
	remote := make(chan error, 1)
	go func() { _, _, e := ws.Read(ctx); remote <- e }()
	controls := make(chan string, 3)
	controlDone := make(chan struct{})
	go readControls(input, controls, controlDone)
	defer func() { input.Close(); <-controlDone }()
	joined := false
	defer func() {
		ws.CloseNow()
		if !joined {
			<-remote
		}
	}()
	replayed := false
	for {
		select {
		case <-ctx.Done():
			return invalid
		case e := <-remote:
			joined = true
			if e == nil || ctx.Err() != nil {
				return invalid
			}
			closed := time.Now()
			return out.Encode(map[string]any{"event": "stream_closed", "transfer_id": transfer.ID, "remote": true, "terminal_status_received": false, "opened_at": opened.UTC(), "closed_at": closed.UTC(), "elapsed_ms": closed.Sub(opened).Milliseconds(), "client_timeout": false})
		case command := <-controls:
			switch command {
			case "replay":
				if replayed || !identifier.MatchString(replayID) || replayID == transfer.ID {
					return invalid
				}
				old, e := release(replayID)
				if e != nil {
					return invalid
				}
				replayed = true
				if e = out.Encode(map[string]any{"event": "release_replayed", "transfer": old}); e != nil {
					return e
				}
			case "cancel":
				ws.CloseNow()
				<-remote
				joined = true
				released, e := release(transfer.ID)
				// The unfinished PUT release must omit its allocation descriptor
				// (terminalRelease). Keep the original request pin intact.
				if e != nil || released.ID != transfer.ID || released.Input != transfer.Input ||
					(transfer.Command != nil && (released.Command == nil || *released.Command != *transfer.Command)) {
					return invalid
				}
				return out.Encode(map[string]any{"event": "released", "transfer": released})
			default:
				return invalid
			}
		}
	}
}
func run() error {
	mode := flag.String("mode", "hold", "hold or release")
	origin := flag.String("origin", "", "TLS loopback origin")
	ca := flag.String("ca-file", "", "CA path")
	state := flag.String("state-dir", "", "dedicated issuer profile")
	project := flag.String("project", "", "project ID")
	machine := flag.String("machine", "", "machine ID")
	request := flag.String("request", "", "stable request ID")
	name := flag.String("name", "", "guest basename")
	transferID := flag.String("transfer-id", "", "release transfer ID")
	replayID := flag.String("replay-release-id", "", "old terminal transfer to replay while holding")
	flag.Parse()
	u, e := url.Parse(*origin)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() || !identifier.MatchString(*project) || !identifier.MatchString(*machine) {
		return invalid
	}
	if *mode != "hold" && *mode != "release" {
		return invalid
	}
	if *mode == "hold" && (!identifier.MatchString(*request) || *name == "" || *transferID != "" || (*replayID != "" && !identifier.MatchString(*replayID))) {
		return invalid
	}
	if *mode == "release" && (!identifier.MatchString(*transferID) || *request != "" || *name != "" || *replayID != "") {
		return invalid
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	c, e := userclient.Open(userclient.Config{Origin: *origin, CAFile: *ca, StateDirectory: *state})
	if e != nil {
		return invalid
	}
	defer c.Close()
	out := json.NewEncoder(os.Stdout)
	release := func(id string) (userclient.FileTransfer, error) {
		return terminalRelease(ctx, c, *project, *machine, id, id == *replayID)
	}
	if *mode == "release" {
		t, e := release(*transferID)
		if e != nil {
			return e
		}
		return out.Encode(map[string]any{"event": "released", "transfer": t})
	}
	input, e := pollableControlInput(os.Stdin)
	if e != nil {
		return invalid
	}
	defer input.Close()
	t, e := c.CreateFileTransfer(ctx, *request, *project, *machine, userclient.FileTransferInput{Action: "put", Name: *name, Size: declaredBytes, ContentSHA256: payloadDigest()})
	if e != nil {
		return invalid
	}
	if e = out.Encode(map[string]any{"event": "admitted", "transfer": t}); e != nil {
		return e
	}
	t, e = c.FileTransferAction(ctx, *project, *machine, t.ID, "prepare")
	if e != nil || t.Phase != "allocated" || t.Command == nil || t.Descriptor == nil {
		return invalid
	}
	if e = c.PinFileTransfer(*request, *project, *machine, t); e != nil {
		return invalid
	}
	ws, opened, e := openStream(ctx, *origin, *ca, *state, *project, *machine, t)
	if e != nil {
		return invalid
	}
	defer ws.CloseNow()
	ws.SetReadLimit(16384)
	if e = sendPartial(ctx, ws); e != nil {
		return invalid
	}
	chunkHash := sha256.Sum256(bytes.Repeat([]byte{'A'}, chunkBytes))
	if e = out.Encode(map[string]any{"event": "partial_sent", "opened_at": opened.UTC(), "transfer": t, "bytes": chunkBytes, "sha256": hex.EncodeToString(chunkHash[:])}); e != nil {
		return e
	}
	return hold(ctx, ws, opened, input, out, t, *replayID, release)
}
func main() {
	if run() != nil {
		os.Stderr.WriteString("warm file client failed\n")
		os.Exit(1)
	}
}
