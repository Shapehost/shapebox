package labnetwork

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const MaxClientLedgerBytes uint64 = 128 << 20

var ErrClientConfig = errors.New("invalid network fixture client configuration")
var ErrClientIdentity = errors.New("network fixture private file identity refused")
var ErrClientEndpoint = errors.New("network fixture endpoint refused")
var ErrClientProtocol = errors.New("network fixture response refused")
var ErrClientLedger = errors.New("network fixture ledger failed; do not restart this run")
var ErrClientRetry = errors.New("network fixture reconnect deadline exhausted")

type ClientConfig struct {
	Endpoint, CredentialFile, CAFile, RunID, RootLedger, DataLedger string
	MaxRequests                                                     uint64
	PayloadBytes                                                    int
	Interval, RequestTimeout, RetryWindow, MaxDuration              time.Duration
	LocalContractOnly                                               bool
	OnProgress                                                      func(ClientProgress) error
}

type ClientProgress struct {
	Version                      int               `json:"version"`
	RunID                        string            `json:"run_id"`
	PID                          int               `json:"pid"`
	ProcessStartedAt             time.Time         `json:"process_started_at"`
	Sequence                     uint64            `json:"sequence"`
	Attempts                     uint64            `json:"attempts"`
	Retries                      uint64            `json:"retries"`
	Endpoint                     string            `json:"endpoint"`
	PinnedIPv4                   string            `json:"pinned_ipv4"`
	LocalContractOnly            bool              `json:"local_contract_only"`
	TLS                          bool              `json:"tls"`
	PayloadBytes                 int               `json:"payload_bytes"`
	VerifiedRequestPayloadBytes  uint64            `json:"verified_request_payload_bytes"`
	VerifiedResponsePayloadBytes uint64            `json:"verified_response_payload_bytes"`
	DifferentFilesystems         bool              `json:"different_filesystems"`
	DialAttempts                 uint64            `json:"dial_attempts"`
	ConnectionsOpened            uint64            `json:"connections_opened"`
	AcknowledgedBytesPerLedger   uint64            `json:"acknowledged_bytes_per_ledger"`
	Receipt                      *ExchangeResponse `json:"receipt,omitempty"`
	Completed                    bool              `json:"completed"`
}

type syncLedger interface {
	io.Writer
	Sync() error
	Close() error
}
type clientDeps struct {
	resolve    func(context.Context, string) ([]netip.Addr, error)
	openLedger func(string) (syncLedger, uint64, error)
}

func defaultClientDeps() clientDeps {
	return clientDeps{
		resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		},
		openLedger: openClientLedger,
	}
}

func clientPrivateFile(path string, max int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrClientIdentity
	}
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrClientIdentity
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var s unix.Stat_t
	if e = unix.Fstat(fd, &s); e != nil || s.Mode&unix.S_IFMT != unix.S_IFREG || s.Mode&0777 != 0600 || s.Uid != uint32(os.Geteuid()) || s.Nlink != 1 || s.Size < 1 || s.Size > max {
		return nil, ErrClientIdentity
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, ErrClientIdentity
	}
	return b, nil
}

func readClientCredential(path string) ([]byte, error) {
	b, e := clientPrivateFile(path, 65)
	if e != nil {
		return nil, e
	}
	b = bytes.TrimSuffix(b, []byte{'\n'})
	if len(b) != 64 || string(b) != strings.ToLower(string(b)) {
		return nil, ErrClientIdentity
	}
	key, e := hex.DecodeString(string(b))
	if e != nil || len(key) != 32 {
		return nil, ErrClientIdentity
	}
	return key, nil
}

func openClientLedger(path string) (syncLedger, uint64, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, 0, ErrClientIdentity
	}
	fd, e := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, 0, ErrClientIdentity
	}
	f := os.NewFile(uintptr(fd), path)
	var s unix.Stat_t
	if e = unix.Fstat(fd, &s); e != nil || s.Mode&unix.S_IFMT != unix.S_IFREG || s.Mode&0777 != 0600 || s.Uid != uint32(os.Geteuid()) || s.Nlink != 1 {
		f.Close()
		return nil, 0, ErrClientIdentity
	}
	// Publish the new name before any acknowledged append. Failure retains the
	// owned file for inspection; never remove/restart an uncertain ledger.
	parent, e := os.Open(filepath.Dir(path))
	if e != nil {
		f.Close()
		return nil, 0, ErrClientIdentity
	}
	e = parent.Sync()
	parent.Close()
	if e != nil {
		f.Close()
		return nil, 0, ErrClientIdentity
	}
	return f, uint64(s.Dev), nil
}

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("240.0.0.0/4"),
}

func publicClientIPv4(a netip.Addr) bool {
	if !a.Is4() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func clientEndpoint(ctx context.Context, raw string, local bool, resolve func(context.Context, string) ([]netip.Addr, error)) (*url.URL, netip.Addr, error) {
	var zero netip.Addr
	u, e := url.Parse(raw)
	if e != nil || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || u.RawPath != "" || (u.Path != "" && u.Path != "/") || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, zero, ErrClientEndpoint
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}
	n, e := strconv.Atoi(port)
	if e != nil || n < 1 || n > 65535 || (!local && ((u.Scheme == "http" && port != "80") || (u.Scheme == "https" && port != "443"))) {
		return nil, zero, ErrClientEndpoint
	}
	var ips []netip.Addr
	if ip, e := netip.ParseAddr(u.Hostname()); e == nil {
		ips = []netip.Addr{ip}
	} else {
		ips, e = resolve(ctx, u.Hostname())
		if e != nil {
			return nil, zero, ErrClientEndpoint
		}
	}
	if len(ips) == 0 || len(ips) > 32 {
		return nil, zero, ErrClientEndpoint
	}
	for _, ip := range ips {
		if !ip.Is4() || local && !ip.IsLoopback() || !local && !publicClientIPv4(ip) {
			return nil, zero, ErrClientEndpoint
		}
	}
	sort.Slice(ips, func(i, j int) bool { return ips[i].Less(ips[j]) })
	u.Path = "/v1/exchange"
	return u, ips[0], nil
}

func RunClient(ctx context.Context, c ClientConfig) (ClientProgress, error) {
	return runClient(ctx, c, defaultClientDeps())
}

func runClient(ctx context.Context, c ClientConfig, d clientDeps) (progress ClientProgress, err error) {
	if ctx == nil || c.MaxRequests < 1 || c.MaxRequests > MaxSequenceLimit || c.PayloadBytes < 1 || c.PayloadBytes > MaxPayloadBytes || c.Interval < 10*time.Millisecond || c.Interval > time.Minute || c.RequestTimeout < time.Second || c.RequestTimeout > 30*time.Second || c.RetryWindow < c.RequestTimeout || c.RetryWindow > 5*time.Minute || c.MaxDuration < time.Second || c.MaxDuration > 12*time.Hour || c.RootLedger == c.DataLedger || d.resolve == nil || d.openLedger == nil {
		return progress, ErrClientConfig
	}
	if _, e := NewRequest(c.RunID, 1, c.PayloadBytes); e != nil {
		return progress, ErrClientConfig
	}
	secret, e := readClientCredential(c.CredentialFile)
	if e != nil {
		return progress, e
	}
	defer clear(secret)
	ctx, cancel := context.WithTimeout(ctx, c.MaxDuration)
	defer cancel()
	dnsCtx, dnsCancel := context.WithTimeout(ctx, 5*time.Second)
	endpoint, pin, e := clientEndpoint(dnsCtx, c.Endpoint, c.LocalContractOnly, d.resolve)
	dnsCancel()
	if e != nil {
		return progress, e
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: endpoint.Hostname()}
	if c.CAFile != "" {
		pem, e := readClientCA(c.CAFile)
		if e != nil || len(pem) == 0 || len(pem) > 1<<20 {
			return progress, ErrClientConfig
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return progress, ErrClientConfig
		}
		tlsConfig.RootCAs = pool
	}
	port := endpoint.Port()
	if port == "" {
		if endpoint.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	var dialAttempts, connectionsOpened atomic.Uint64
	defer func() {
		progress.DialAttempts = dialAttempts.Load()
		progress.ConnectionsOpened = connectionsOpened.Load()
	}()
	dialer := &net.Dialer{Timeout: c.RequestTimeout, KeepAlive: 15 * time.Second}
	transport := &http.Transport{Proxy: nil, TLSClientConfig: tlsConfig, ForceAttemptHTTP2: false, MaxConnsPerHost: 1, MaxIdleConns: 1, MaxIdleConnsPerHost: 1, IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: c.RequestTimeout, MaxResponseHeaderBytes: 8192, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		dialAttempts.Add(1)
		conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(pin.String(), port))
		if err == nil {
			connectionsOpened.Add(1)
		}
		return conn, err
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: c.RequestTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	root, rootDev, e := d.openLedger(c.RootLedger)
	if e != nil {
		return progress, e
	}
	defer root.Close()
	data, dataDev, e := d.openLedger(c.DataLedger)
	if e != nil {
		return progress, e
	}
	defer data.Close()
	if rootDev == dataDev && !c.LocalContractOnly {
		return progress, ErrClientIdentity
	}
	progress = ClientProgress{Version: 1, RunID: c.RunID, PID: os.Getpid(), ProcessStartedAt: time.Now().UTC(), Endpoint: endpoint.String(), PinnedIPv4: pin.String(), LocalContractOnly: c.LocalContractOnly, TLS: endpoint.Scheme == "https", PayloadBytes: c.PayloadBytes, DifferentFilesystems: rootDev != dataDev}
	if c.OnProgress != nil {
		if e = c.OnProgress(progress); e != nil {
			return progress, ErrClientLedger
		}
	}
	for sequence := uint64(1); sequence <= c.MaxRequests; sequence++ {
		request, e := NewRequest(c.RunID, sequence, c.PayloadBytes)
		if e != nil {
			return progress, ErrClientProtocol
		}
		body, e := json.Marshal(request)
		if e != nil {
			return progress, ErrClientProtocol
		}
		signature, e := RequestMAC(request, secret)
		if e != nil {
			return progress, ErrClientProtocol
		}
		response, e := exchangeClient(ctx, client, endpoint.String(), body, signature, request, secret, c.RetryWindow, &progress)
		if e != nil {
			return progress, e
		}
		ledger, e := json.Marshal(struct {
			Version        int       `json:"version"`
			RunID          string    `json:"run_id"`
			Sequence       uint64    `json:"sequence"`
			PayloadBytes   int       `json:"payload_bytes"`
			PayloadSHA256  string    `json:"payload_sha256"`
			ResponseSHA256 string    `json:"response_sha256"`
			CommittedAt    time.Time `json:"committed_at"`
			MAC            string    `json:"mac"`
		}{response.Version, response.RunID, response.Sequence, c.PayloadBytes, response.PayloadSHA256, response.ResponseSHA256, response.CommittedAt, response.MAC})
		if e != nil {
			return progress, ErrClientProtocol
		}
		ledger = append(ledger, '\n')
		if uint64(len(ledger)) > MaxClientLedgerBytes-progress.AcknowledgedBytesPerLedger {
			return progress, ErrClientLedger
		}
		for _, file := range []syncLedger{root, data} {
			if e = writeClientFull(file, ledger); e != nil {
				return progress, ErrClientLedger
			}
			if e = file.Sync(); e != nil {
				return progress, ErrClientLedger
			}
		}
		progress.Sequence = sequence
		progress.VerifiedRequestPayloadBytes += uint64(len(request.Payload))
		progress.VerifiedResponsePayloadBytes += uint64(len(response.Response))
		progress.DialAttempts = dialAttempts.Load()
		progress.ConnectionsOpened = connectionsOpened.Load()
		progress.AcknowledgedBytesPerLedger += uint64(len(ledger))
		progress.Receipt = &response
		if c.OnProgress != nil {
			if e = c.OnProgress(progress); e != nil {
				return progress, ErrClientLedger
			}
		}
		if sequence < c.MaxRequests {
			if e = clientSleep(ctx, c.Interval); e != nil {
				return progress, e
			}
		}
	}
	progress.Completed = true
	if c.OnProgress != nil {
		if e = c.OnProgress(progress); e != nil {
			return progress, ErrClientLedger
		}
	}
	return progress, nil
}

func writeClientFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, e := w.Write(b)
		if e != nil {
			return e
		}
		if n <= 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
func clientSleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func exchangeClient(ctx context.Context, client *http.Client, endpoint string, body []byte, signature string, request ExchangeRequest, secret []byte, window time.Duration, progress *ClientProgress) (ExchangeResponse, error) {
	var zero ExchangeResponse
	ctx, cancel := context.WithTimeout(ctx, window)
	defer cancel()
	backoff := 100 * time.Millisecond
	for {
		if ctx.Err() != nil {
			return zero, ErrClientRetry
		}
		q, e := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if e != nil {
			return zero, ErrClientProtocol
		}
		q.Header.Set("Content-Type", "application/json")
		q.Header.Set("Authorization", "AC-HMAC-SHA256 "+signature)
		progress.Attempts++
		response, e := client.Do(q)
		retry := e != nil
		if e == nil {
			data, readErr := io.ReadAll(io.LimitReader(response.Body, int64(MaxPayloadBytes*2+4097)))
			response.Body.Close()
			if len(data) > MaxPayloadBytes*2+4096 {
				return zero, ErrClientProtocol
			}
			if response.StatusCode == http.StatusServiceUnavailable || response.StatusCode == http.StatusTooManyRequests {
				retry = true
			} else if response.StatusCode != http.StatusOK {
				return zero, ErrClientProtocol
			} else if readErr != nil {
				retry = true
			} else {
				var r ExchangeResponse
				decoder := json.NewDecoder(bytes.NewReader(data))
				decoder.DisallowUnknownFields()
				if decoder.Decode(&r) != nil || decoder.Decode(&struct{}{}) != io.EOF || ValidateResponse(request, r, secret) != nil {
					return zero, ErrClientProtocol
				}
				return r, nil
			}
		}
		if !retry {
			return zero, ErrClientProtocol
		}
		progress.Retries++
		if clientSleep(ctx, backoff) != nil {
			return zero, ErrClientRetry
		}
		if backoff < 2*time.Second {
			backoff *= 2
			if backoff > 2*time.Second {
				backoff = 2 * time.Second
			}
		}
	}
}

// Error output intentionally contains no server body, URL, header or credential.
func ClientErrorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrClientConfig):
		return "configuration"
	case errors.Is(err, ErrClientIdentity):
		return "private_file_identity"
	case errors.Is(err, ErrClientEndpoint):
		return "endpoint"
	case errors.Is(err, ErrClientLedger):
		return "ledger_uncertain"
	case errors.Is(err, ErrClientRetry):
		return "reconnect_deadline"
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
		return "deadline"
	default:
		return "protocol"
	}
}

func readClientCA(path string) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrClientConfig
	}
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrClientConfig
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var s unix.Stat_t
	if e = unix.Fstat(fd, &s); e != nil || s.Mode&unix.S_IFMT != unix.S_IFREG || s.Size < 1 || s.Size > 1<<20 {
		return nil, ErrClientConfig
	}
	b, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if e != nil || len(b) > 1<<20 {
		return nil, ErrClientConfig
	}
	return b, nil
}
