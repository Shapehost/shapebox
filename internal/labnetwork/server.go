package labnetwork

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	ErrConfiguration = errors.New("invalid lab network configuration")
	ErrPrivateFile   = errors.New("unsafe lab network private input")
	ErrJournal       = errors.New("invalid or interrupted lab network journal")
	ErrBusy          = errors.New("lab network journal already in use")
)

const journalLimit = 8192

type Config struct {
	StateDirectory string
	CredentialFile string
	RunID          string
	PayloadBytes   int
	MaxSequence    uint64
	MaxConcurrency int
}
type journal struct {
	LockDevice     uint64    `json:"lock_device"`
	LockInode      uint64    `json:"lock_inode"`
	Version        int       `json:"version"`
	RunID          string    `json:"run_id"`
	PayloadBytes   int       `json:"payload_bytes"`
	MaxSequence    uint64    `json:"max_sequence"`
	Sequence       uint64    `json:"sequence"`
	PayloadSHA256  string    `json:"payload_sha256"`
	ResponseSHA256 string    `json:"response_sha256"`
	CommittedAt    time.Time `json:"committed_at"`
	MAC            string    `json:"mac"`
}
type Server struct {
	rootInfo, lockInfo, stateInfo os.FileInfo
	mu                            sync.Mutex
	config                        Config
	secret                        []byte
	root                          *os.Root
	lock                          *os.File
	state                         journal
	sem                           chan struct{}
	poisoned, closed              bool
	// Tests inject failures only at durable-write boundaries. Never configured by
	// the executable or exposed through HTTP.
	fault func(string) error
}

func fileOwned(info os.FileInfo, mode os.FileMode) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && st.Nlink == 1 && info.Mode().IsRegular() && info.Mode().Perm() == mode
}
func canonicalPath(path string) (string, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", ErrPrivateFile
	}
	resolved, e := filepath.EvalSymlinks(path)
	if e != nil || resolved != path {
		return "", ErrPrivateFile
	}
	return path, nil
}
func readPrivate(path string, limit int) ([]byte, error) {
	path, e := canonicalPath(path)
	if e != nil {
		return nil, e
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrPrivateFile
	}
	f := os.NewFile(uintptr(fd), "private input")
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !fileOwned(st, 0600) || st.Size() < 1 || st.Size() > int64(limit) {
		return nil, ErrPrivateFile
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if e != nil || len(b) > limit || int64(len(b)) != st.Size() {
		return nil, ErrPrivateFile
	}
	return b, nil
}

// ReadSecret accepts one private 0600 owner-owned regular file containing 64
// lowercase hexadecimal characters, with an optional single final newline.
func ReadSecret(path string) ([]byte, error) {
	b, e := readPrivate(path, 65)
	if e != nil {
		return nil, e
	}
	s := strings.TrimSuffix(string(b), "\n")
	if !validHex(s, 64) {
		return nil, ErrPrivateFile
	}
	key, e := hex.DecodeString(s)
	if e != nil {
		return nil, ErrPrivateFile
	}
	return key, nil
}

// LoadTLSCertificate never prints or returns private key content. Supplying TLS
// is optional for the deterministic test payload; HTTPS authenticates transport
// and adds confidentiality beyond the protocol's request/response authentication.
func LoadTLSCertificate(certPath, keyPath string) (tls.Certificate, error) {
	var empty tls.Certificate
	key, e := readPrivate(keyPath, 64<<10)
	if e != nil {
		return empty, e
	}
	path, e := canonicalPath(certPath)
	if e != nil {
		return empty, e
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return empty, ErrPrivateFile
	}
	f := os.NewFile(uintptr(fd), "certificate input")
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > 128<<10 {
		return empty, ErrPrivateFile
	}
	cert, e := io.ReadAll(io.LimitReader(f, (128<<10)+1))
	if e != nil || int64(len(cert)) != st.Size() {
		return empty, ErrPrivateFile
	}
	parsed, e := tls.X509KeyPair(cert, key)
	if e != nil {
		return empty, ErrPrivateFile
	}
	return parsed, nil
}

func NewServer(cfg Config) (*Server, error) { return newServer(cfg, nil) }
func newServer(cfg Config, fault func(string) error) (result *Server, err error) {
	if cfg.PayloadBytes == 0 {
		cfg.PayloadBytes = DefaultPayloadBytes
	}
	if cfg.MaxSequence == 0 {
		cfg.MaxSequence = MaxSequenceLimit
	}
	if cfg.MaxConcurrency == 0 {
		cfg.MaxConcurrency = 8
	}
	if !validRun(cfg.RunID) || cfg.PayloadBytes < 1 || cfg.PayloadBytes > MaxPayloadBytes || cfg.MaxSequence > MaxSequenceLimit || cfg.MaxConcurrency < 1 || cfg.MaxConcurrency > 16 {
		return nil, ErrConfiguration
	}
	secret, e := ReadSecret(cfg.CredentialFile)
	if e != nil {
		return nil, e
	}
	path, e := canonicalPath(cfg.StateDirectory)
	if e != nil {
		return nil, e
	}
	info, e := os.Lstat(path)
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, ErrPrivateFile
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return nil, ErrPrivateFile
	}
	root, e := os.OpenRoot(path)
	if e != nil {
		return nil, ErrPrivateFile
	}
	s := &Server{config: cfg, secret: secret, root: root, sem: make(chan struct{}, cfg.MaxConcurrency), fault: fault}
	defer func() {
		if err != nil {
			s.Close()
		}
	}()
	s.rootInfo = info
	dir, e := root.Open(".")
	if e != nil {
		return nil, ErrJournal
	}
	opened, e := dir.Stat()
	if e != nil || !os.SameFile(opened, info) {
		dir.Close()
		return nil, ErrJournal
	}
	entries, e := dir.ReadDir(3)
	dir.Close()
	if e != nil && e != io.EOF || len(entries) > 2 {
		return nil, ErrJournal
	}
	hasLock, hasState := false, false
	for _, entry := range entries {
		switch entry.Name() {
		case "owner.lock":
			hasLock = true
		case "state.json":
			hasState = true
		default:
			return nil, ErrJournal
		}
	}
	if hasLock != hasState {
		return nil, ErrJournal
	}
	fresh := !hasLock
	flags := os.O_RDWR | syscall.O_NOFOLLOW
	if fresh {
		flags |= os.O_CREATE | os.O_EXCL
	}
	lock, e := root.OpenFile("owner.lock", flags, 0600)
	if e != nil {
		return nil, ErrJournal
	}
	s.lock = lock
	li, e := lock.Stat()
	if e != nil || !fileOwned(li, 0600) || li.Size() != 0 {
		return nil, ErrJournal
	}
	s.lockInfo = li
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return nil, ErrBusy
	}
	f, e := root.OpenFile("state.json", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if fresh && errors.Is(e, os.ErrNotExist) {
		identity := li.Sys().(*syscall.Stat_t)
		s.state = journal{Version: 1, RunID: cfg.RunID, PayloadBytes: cfg.PayloadBytes, MaxSequence: cfg.MaxSequence, LockDevice: uint64(identity.Dev), LockInode: identity.Ino}
		if e = s.persist(s.state); e != nil {
			return nil, ErrJournal
		}
		return s, nil
	}
	if e != nil || fresh {
		if f != nil {
			f.Close()
		}
		return nil, ErrJournal
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !fileOwned(st, 0600) || st.Size() < 1 || st.Size() > journalLimit {
		return nil, ErrJournal
	}
	raw, e := io.ReadAll(io.LimitReader(f, journalLimit+1))
	if e != nil || len(raw) > journalLimit || int64(len(raw)) != st.Size() {
		return nil, ErrJournal
	}
	if decodeOne(raw, &s.state) != nil {
		return nil, ErrJournal
	}
	expected, e := json.Marshal(s.state)
	if e != nil || !bytes.Equal(raw, append(expected, '\n')) || !s.validJournal(s.state) {
		return nil, ErrJournal
	}
	s.stateInfo = st
	if e = s.verifyOwnership(); e != nil {
		return nil, ErrJournal
	}
	// A previous process may have renamed the last state but failed before
	// syncing the directory. Finish both durability boundaries on every reopen
	// before allowing even an identical replay to acknowledge that state.
	if e = s.boundary("recovery-before-file-sync"); e != nil {
		return nil, ErrJournal
	}
	if e = f.Sync(); e != nil {
		return nil, ErrJournal
	}
	if e = s.boundary("recovery-after-file-sync"); e != nil {
		return nil, ErrJournal
	}
	recoveryDir, e := root.Open(".")
	if e != nil {
		return nil, ErrJournal
	}
	if e = s.boundary("recovery-before-directory-sync"); e == nil {
		e = recoveryDir.Sync()
	}
	closeErr := recoveryDir.Close()
	if e != nil || closeErr != nil {
		return nil, ErrJournal
	}
	if e = s.boundary("recovery-after-directory-sync"); e != nil {
		return nil, ErrJournal
	}
	return s, nil
}
func decodeOne(raw []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(out); e != nil {
		return ErrProtocol
	}
	if e := d.Decode(&struct{}{}); e != io.EOF {
		return ErrProtocol
	}
	return nil
}
func (s *Server) journalMAC(j journal) string {
	j.MAC = ""
	b, _ := json.Marshal(j)
	v, _ := mac(s.secret, append([]byte("agents-cloud-lab-network-journal-v1\n"), b...))
	return v
}
func (s *Server) validJournal(j journal) bool {
	c := s.config
	identity := s.lockInfo.Sys().(*syscall.Stat_t)
	if j.LockDevice != uint64(identity.Dev) || j.LockInode != identity.Ino {
		return false
	}
	if j.Version != 1 || j.RunID != c.RunID || j.PayloadBytes != c.PayloadBytes || j.MaxSequence != c.MaxSequence || j.Sequence > c.MaxSequence || !validHex(j.MAC, 64) || !hmac.Equal([]byte(j.MAC), []byte(s.journalMAC(j))) {
		return false
	}
	if j.Sequence == 0 {
		return j.PayloadSHA256 == "" && j.ResponseSHA256 == "" && j.CommittedAt.IsZero()
	}
	q, e := NewRequest(j.RunID, j.Sequence, j.PayloadBytes)
	if e != nil || q.PayloadSHA256 != j.PayloadSHA256 {
		return false
	}
	response, e := DeterministicPayload(j.RunID, j.Sequence, "response", j.PayloadBytes)
	return e == nil && digest(response) == j.ResponseSHA256 && !j.CommittedAt.IsZero() && j.CommittedAt.Location() == time.UTC
}

// verifyOwnership binds the held lock, directory and exact last state before
// every mutation or replay. Missing/replaced names never authorize a fresh run.
func (s *Server) verifyOwnership() error {
	current, e := os.Lstat(s.config.StateDirectory)
	if e != nil || !os.SameFile(current, s.rootInfo) || !current.IsDir() || current.Mode().Perm() != 0700 {
		return ErrJournal
	}
	named, e := s.root.Lstat("owner.lock")
	if e != nil || !fileOwned(named, 0600) || !os.SameFile(named, s.lockInfo) {
		return ErrJournal
	}
	held, e := s.lock.Stat()
	if e != nil || !fileOwned(held, 0600) || !os.SameFile(held, s.lockInfo) {
		return ErrJournal
	}
	if s.stateInfo == nil {
		if _, e = s.root.Lstat("state.json"); !errors.Is(e, os.ErrNotExist) {
			return ErrJournal
		}
		return nil
	}
	f, e := s.root.OpenFile("state.json", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return ErrJournal
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !fileOwned(info, 0600) || !os.SameFile(info, s.stateInfo) || info.Size() < 1 || info.Size() > journalLimit {
		return ErrJournal
	}
	raw, e := io.ReadAll(io.LimitReader(f, journalLimit+1))
	if e != nil || int64(len(raw)) != info.Size() {
		return ErrJournal
	}
	expected, e := json.Marshal(s.state)
	if e != nil || !bytes.Equal(raw, append(expected, '\n')) {
		return ErrJournal
	}
	return nil
}
func (s *Server) boundary(stage string) error {
	if s.fault != nil {
		return s.fault(stage)
	}
	return nil
}

// persist never removes a partial write or retries an uncertain rename. The
// instance becomes unavailable on any failure; restart validates the exact
// durable state and refuses an abandoned state.next for operator inspection.
func (s *Server) persist(j journal) error {
	if e := s.verifyOwnership(); e != nil {
		return e
	}
	j.MAC = s.journalMAC(j)
	raw, e := json.Marshal(j)
	if e != nil || len(raw)+1 > journalLimit {
		return ErrJournal
	}
	raw = append(raw, '\n')
	if e = s.boundary("before-create"); e != nil {
		return e
	}
	f, e := s.root.OpenFile("state.next", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	if _, e = f.Write(raw); e == nil {
		e = s.boundary("before-file-sync")
	}
	if e == nil {
		e = f.Sync()
	}
	if e == nil {
		e = s.boundary("after-file-sync")
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	if e = s.boundary("before-rename"); e != nil {
		return e
	}
	if e = s.verifyOwnership(); e != nil {
		return e
	}
	if e = s.root.Rename("state.next", "state.json"); e != nil {
		return e
	}
	if e = s.boundary("after-rename"); e != nil {
		return e
	}
	dir, e := s.root.Open(".")
	if e != nil {
		return e
	}
	defer dir.Close()
	if e = s.boundary("before-directory-sync"); e != nil {
		return e
	}
	if e = dir.Sync(); e != nil {
		return e
	}
	if e = s.boundary("after-directory-sync"); e != nil {
		return e
	}
	info, e := s.root.Lstat("state.json")
	if e != nil || !fileOwned(info, 0600) {
		return ErrJournal
	}
	s.state = j
	s.stateInfo = info
	return s.verifyOwnership()
}
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var e error
	if s.lock != nil {
		e = s.lock.Close()
	}
	if s.root != nil {
		e = errors.Join(e, s.root.Close())
	}
	return e
}
func failure(w http.ResponseWriter, status int, label string) {
	w.WriteHeader(status)
	io.WriteString(w, `{"error":"`+label+`"}`+"\n")
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path != ExchangePath || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		failure(w, 404, "not_found")
		return
	}
	if r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return
	}
	if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Content-Encoding") != "" {
		failure(w, 415, "unsupported_encoding")
		return
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], AuthorizationScheme+" ") || !validHex(strings.TrimPrefix(values[0], AuthorizationScheme+" "), 64) {
		failure(w, 401, "unauthorized")
		return
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		failure(w, 429, "busy")
		return
	}
	if r.ContentLength > MaxWireBytes {
		failure(w, 413, "body_too_large")
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxWireBytes))
	if e != nil {
		failure(w, 413, "body_too_large")
		return
	}
	var q ExchangeRequest
	if decodeOne(raw, &q) != nil {
		failure(w, 400, "invalid_request")
		return
	}
	signature, e := RequestMAC(q, s.secret)
	if e != nil {
		failure(w, 400, "invalid_request")
		return
	}
	if !hmac.Equal([]byte(signature), []byte(strings.TrimPrefix(values[0], AuthorizationScheme+" "))) {
		failure(w, 401, "unauthorized")
		return
	}
	if q.RunID != s.config.RunID || len(q.Payload) != s.config.PayloadBytes {
		failure(w, 409, "run_configuration_conflict")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.poisoned {
		failure(w, 503, "journal_unavailable")
		return
	}
	if e = s.verifyOwnership(); e != nil {
		s.poisoned = true
		failure(w, 503, "journal_unavailable")
		return
	}
	if e = r.Context().Err(); e != nil {
		return
	}
	if q.Sequence > s.config.MaxSequence {
		failure(w, 409, "sequence_limit")
		return
	}
	if q.Sequence != s.state.Sequence && q.Sequence != s.state.Sequence+1 {
		failure(w, 409, "sequence_conflict")
		return
	}
	if q.Sequence == s.state.Sequence && q.PayloadSHA256 != s.state.PayloadSHA256 {
		failure(w, 409, "sequence_conflict")
		return
	}
	payload, e := DeterministicPayload(q.RunID, q.Sequence, "response", len(q.Payload))
	if e != nil {
		failure(w, 400, "invalid_request")
		return
	}
	if q.Sequence == s.state.Sequence+1 {
		next := s.state
		next.Sequence = q.Sequence
		next.PayloadSHA256 = q.PayloadSHA256
		next.ResponseSHA256 = digest(payload)
		next.CommittedAt = time.Now().UTC()
		next.MAC = ""
		if e = s.persist(next); e != nil {
			s.poisoned = true
			failure(w, 503, "journal_unavailable")
			return
		}
	}
	response := ExchangeResponse{Version: 1, RunID: q.RunID, Sequence: q.Sequence, PayloadSHA256: q.PayloadSHA256, Response: payload, ResponseSHA256: s.state.ResponseSHA256, CommittedAt: s.state.CommittedAt}
	response.MAC, e = responseMAC(q, response, s.secret)
	if e != nil {
		s.poisoned = true
		failure(w, 503, "journal_unavailable")
		return
	}
	// No successful response is emitted until both file and parent directory sync.
	json.NewEncoder(w).Encode(response)
}

// HTTPServer bounds HTTP parsing and response I/O. Serve additionally bounds
// accepted sockets; constructing this server alone does not impose that bound.
func (s *Server) HTTPServer() *http.Server {
	return &http.Server{Handler: s, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192, ErrorLog: log.New(io.Discard, "", 0)}
}
func (s *Server) Serve(ctx context.Context, listener net.Listener, tlsConfig *tls.Config) error {
	bounded := &limitedListener{Listener: listener, sem: make(chan struct{}, 32), done: make(chan struct{})}
	var serving net.Listener = bounded
	if tlsConfig != nil {
		serving = tls.NewListener(bounded, tlsConfig)
	}
	server := s.HTTPServer()
	done := make(chan error, 1)
	go func() { done <- server.Serve(serving) }()
	select {
	case e := <-done:
		if errors.Is(e, http.ErrServerClosed) {
			return nil
		}
		return e
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		e := server.Shutdown(shutdown)
		if e != nil {
			server.Close()
		}
		<-done
		return e
	}
}

type limitedListener struct {
	net.Listener
	sem  chan struct{}
	done chan struct{}
	once sync.Once
}

func (l *limitedListener) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, e := l.Listener.Accept()
	if e != nil {
		<-l.sem
		return nil, e
	}
	return &limitedConn{Conn: c, release: func() { <-l.sem }}, nil
}
func (l *limitedListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error { e := c.Conn.Close(); c.once.Do(c.release); return e }
