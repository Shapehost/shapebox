//go:build linux

// sec28-multi-cp-probe measures request limits with several control-plane
// processes on one PostgreSQL (register SEC-28). It is lab evidence tooling,
// not product code. It runs inside one disposable container next to a
// disposable PostgreSQL:
//
//   - N real control-plane binaries (built from the commit under test) on
//     127.0.0.1:8441.., all with the same configuration and external origin;
//   - a round-robin TLS-terminating reverse proxy on 127.0.0.2:9443 that
//     appends the peer it saw to X-Forwarded-For and re-encrypts to the
//     backends; trusted_proxies lists only 127.0.0.2/32, so clients cannot
//     choose their address;
//   - clients that bind distinct loopback source addresses (127.64.0.0/10),
//     so every simulated client address is a real TCP peer of the proxy.
//
// Node mTLS routes go directly to each backend (a TLS-terminating proxy
// cannot carry the node client certificate). The probe never prints a
// password, session, CSRF or enrollment token.
//
// Usage: sec28-multi-cp-probe -bin /tmp/bin/control-plane -work /tmp/sec28 -out result.json
// with AGENTS_CLOUD_TEST_DATABASE_URL set to an empty database.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ccycv/agents-cloud/internal/auth"
	"github.com/ccycv/agents-cloud/internal/bootstrapfile"
	"github.com/ccycv/agents-cloud/internal/nodepki"
	_ "github.com/jackc/pgx/v5/stdlib"
)

const (
	proxyAddr  = "127.0.0.2:9443"
	origin     = "https://" + proxyAddr
	pinHeader  = "Sec28-Backend"
	badPass    = "wrong-password-sec28"
	adminEmail = "admin@sec28.test"
	userEmail  = "victim@sec28.test"
	knownEmail = "known%d@sec28.test"
)

var (
	binPath  = flag.String("bin", "/tmp/bin/control-plane", "control-plane binary")
	workDir  = flag.String("work", "/tmp/sec28", "private work directory")
	outPath  = flag.String("out", "/tmp/sec28/result.json", "result JSON")
	nProc    = flag.Int("n", 3, "control-plane processes")
	only     = flag.String("only", "", "comma-separated scenario names to run (default all)")
	dbURL    string
	rootPool *x509.CertPool
)

// ---------- setup ----------

type cp struct {
	idx    int
	listen string
	config string
	cmd    *exec.Cmd
	log    *os.File
}

type world struct {
	cps        []*cp
	proxy      *proxy
	adminPass  string
	userPass   string
	knownPass  string
	admin      session
	project    string
	nodeCert   tls.Certificate
	nextSource uint32
}

type session struct{ cookie, csrf string }

func must(err error, what string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "sec28: %s: %v\n", what, err)
		os.Exit(2)
	}
}

func writePrivate(path string, b []byte) {
	must(os.WriteFile(path, b, 0o600), "write "+filepath.Base(path))
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func setupFiles() {
	must(os.MkdirAll(*workDir, 0o700), "work dir")
	must(os.Chmod(*workDir, 0o700), "work dir mode")
	writePrivate(filepath.Join(*workDir, "database-url"), []byte(dbURL+"\n"))
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err, "tls key")
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "sec28 probe"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("127.0.0.2")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	must(err, "tls cert")
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	writePrivate(filepath.Join(*workDir, "tls.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	writePrivate(filepath.Join(*workDir, "tls.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	leaf, _ := x509.ParseCertificate(der)
	rootPool = x509.NewCertPool()
	rootPool.AddCert(leaf)
	caCert, caKey, err := nodepki.GenerateCA()
	must(err, "node CA")
	writePrivate(filepath.Join(*workDir, "node-ca.crt"), caCert)
	writePrivate(filepath.Join(*workDir, "node-ca.key"), caKey)
}

func writeConfig(path, listen string, limits map[string]any) {
	c := map[string]any{
		"listen":            listen,
		"external_origin":   origin,
		"database_url_file": filepath.Join(*workDir, "database-url"),
		"tls_cert_file":     filepath.Join(*workDir, "tls.crt"),
		"tls_key_file":      filepath.Join(*workDir, "tls.key"),
		"node_ca_cert_file": filepath.Join(*workDir, "node-ca.crt"),
		"node_ca_key_file":  filepath.Join(*workDir, "node-ca.key"),
		"trusted_proxies":   []string{"127.0.0.2/32"},
	}
	if limits != nil {
		c["request_limits"] = limits
	}
	b, _ := json.Marshal(c)
	writePrivate(path, b)
}

func (c *cp) start() {
	if c.log == nil {
		f, err := os.OpenFile(filepath.Join(*workDir, fmt.Sprintf("cp%d.log", c.idx)), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		must(err, "cp log")
		c.log = f
	}
	c.cmd = exec.Command(*binPath, "--config", c.config)
	c.cmd.Stdout, c.cmd.Stderr = c.log, c.log
	must(c.cmd.Start(), "start cp")
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		if st, _, _, _ := direct(c, http.MethodGet, "/healthz", nil, nil, nil); st == 200 {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	must(errors.New("not healthy in 90 s"), fmt.Sprintf("cp%d start", c.idx))
}

func (c *cp) stop() {
	if c.cmd == nil || c.cmd.Process == nil {
		return
	}
	c.cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() { c.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		c.cmd.Process.Kill()
		<-done
	}
	c.cmd = nil
}

// ---------- proxy ----------

type proxy struct {
	backends []*url.URL
	rr       atomic.Uint64
	mu       sync.Mutex
	counts   map[int]map[int]int // backend -> status -> count
	srv      *http.Server
}

type backendKey struct{}

func newProxy(cps []*cp) *proxy {
	p := &proxy{counts: map[int]map[int]int{}}
	for _, c := range cps {
		p.backends = append(p.backends, &url.URL{Scheme: "https", Host: c.listen})
	}
	// The proxy connects to the backends from its trusted address.
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}, Timeout: 5 * time.Second}
	transport := &http.Transport{DialContext: dialer.DialContext, TLSClientConfig: &tls.Config{RootCAs: rootPool, ServerName: "127.0.0.1"}, MaxIdleConnsPerHost: 256, ForceAttemptHTTP2: false}
	rp := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			i := int(p.rr.Add(1)-1) % len(p.backends)
			if pin := r.In.Header.Get(pinHeader); pin != "" {
				if n, err := strconv.Atoi(pin); err == nil && n >= 1 && n <= len(p.backends) {
					i = n - 1
				}
			}
			r.Out.Header.Del(pinHeader)
			r.SetURL(p.backends[i])
			r.Out.Host = r.In.Host
			r.SetXForwarded() // appends the peer the proxy saw; X-Forwarded-Host/Proto are ignored by the CP
			*r.Out = *r.Out.WithContext(context.WithValue(r.Out.Context(), backendKey{}, i))
		},
		Transport: transport,
		ModifyResponse: func(resp *http.Response) error {
			i, _ := resp.Request.Context().Value(backendKey{}).(int)
			p.mu.Lock()
			if p.counts[i] == nil {
				p.counts[i] = map[int]int{}
			}
			p.counts[i][resp.StatusCode]++
			p.mu.Unlock()
			resp.Header.Set("Sec28-Backend", strconv.Itoa(i+1))
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) { w.WriteHeader(http.StatusBadGateway) },
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(*workDir, "tls.crt"), filepath.Join(*workDir, "tls.key"))
	must(err, "proxy cert")
	p.srv = &http.Server{Addr: proxyAddr, Handler: rp, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}}
	ln, err := net.Listen("tcp", proxyAddr)
	must(err, "proxy listen")
	go p.srv.ServeTLS(ln, "", "")
	return p
}

func (p *proxy) reset() map[int]map[int]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.counts
	p.counts = map[int]map[int]int{}
	return out
}

// ---------- clients ----------

var transports sync.Map // source IP -> *http.Transport

func transportFor(src string) *http.Transport {
	if t, ok := transports.Load(src); ok {
		return t.(*http.Transport)
	}
	d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Timeout: 5 * time.Second}
	t := &http.Transport{DialContext: d.DialContext, TLSClientConfig: &tls.Config{RootCAs: rootPool, ServerName: "127.0.0.2"}, MaxIdleConnsPerHost: 64, ForceAttemptHTTP2: false}
	actual, _ := transports.LoadOrStore(src, t)
	return actual.(*http.Transport)
}

// source returns a fresh client address in 127.64.0.0/10.
func (w *world) source() string {
	n := atomic.AddUint32(&w.nextSource, 1)
	return fmt.Sprintf("127.%d.%d.%d", 64+(n>>16)&63, (n>>8)&255, n&255)
}

type result struct {
	status  int
	err     string
	latency time.Duration
	backend int
	retry   string
}

func send(client *http.Client, method, target string, body any, hdr map[string]string) result {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, target, rd)
	req.Host = proxyAddr
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	start := time.Now()
	resp, err := client.Do(req)
	lat := time.Since(start)
	if err != nil {
		return result{status: -1, err: "transport", latency: lat}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var parsed struct {
		Error string `json:"error"`
		Scope string `json:"scope"`
	}
	json.Unmarshal(raw, &parsed)
	code := parsed.Error
	if parsed.Scope != "" {
		code += ":" + parsed.Scope
	}
	b, _ := strconv.Atoi(resp.Header.Get("Sec28-Backend"))
	return result{status: resp.StatusCode, err: code, latency: lat, backend: b, retry: resp.Header.Get("Retry-After")}
}

// viaProxy sends one browser request from src through the proxy.
func viaProxy(src, method, path string, body any, s *session, pin int) result {
	hdr := map[string]string{}
	if method == http.MethodPost && !strings.HasSuffix(path, "/redeem") {
		// Redeem is a machine route: it refuses any Origin or Cookie.
		hdr["Origin"] = origin
	}
	if s != nil {
		hdr["Cookie"] = "__Host-agents-cloud=" + s.cookie
		if method == http.MethodPost {
			hdr["X-CSRF-Token"] = s.csrf
		}
	}
	if pin > 0 {
		hdr[pinHeader] = strconv.Itoa(pin)
	}
	return send(&http.Client{Transport: transportFor(src), Timeout: 30 * time.Second}, method, "https://"+proxyAddr+path, body, hdr)
}

var directClients sync.Map

// direct sends to one backend without the proxy (node mTLS, health).
func direct(c *cp, method, path string, body any, cert *tls.Certificate, hdr map[string]string) (int, string, time.Duration, http.Header) {
	key := c.listen
	if cert != nil {
		key += "+node"
	}
	cl, ok := directClients.Load(key)
	if !ok {
		cfg := &tls.Config{RootCAs: rootPool, ServerName: "127.0.0.1"}
		if cert != nil {
			cfg.Certificates = []tls.Certificate{*cert}
		}
		cl, _ = directClients.LoadOrStore(key, &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, MaxIdleConnsPerHost: 64}})
	}
	var rd io.Reader
	if raw, isRaw := body.([]byte); isRaw {
		rd = bytes.NewReader(raw)
	} else if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "https://"+c.listen+path, rd)
	req.Host = proxyAddr
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	start := time.Now()
	resp, err := cl.(*http.Client).Do(req)
	lat := time.Since(start)
	if err != nil {
		return -1, "", lat, nil
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, string(raw), lat, resp.Header
}

// ---------- bootstrap of the installation ----------

func (w *world) bootstrap() {
	db, err := sql.Open("pgx", dbURL)
	must(err, "db open")
	defer db.Close()
	tokenFile := filepath.Join(*workDir, "bootstrap-token")
	token, err := bootstrapfile.Prepare(tokenFile)
	must(err, "bootstrap token")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	must(auth.NewService(db).IssueBootstrap(ctx, token, 15*time.Minute), "issue bootstrap")
	w.adminPass, w.userPass = "admin-"+randomHex(12), "user-"+randomHex(12)
	r, s := loginLike(w.source(), "/v1/bootstrap", map[string]string{"token": token, "email": adminEmail, "password": w.adminPass, "project": "sec28"})
	if r.status != 200 {
		must(fmt.Errorf("status %d %s", r.status, r.err), "bootstrap redeem")
	}
	w.admin = s
	// project id
	var projects struct {
		Projects []struct {
			ID string `json:"id"`
		} `json:"projects"`
	}
	st, body := rawProxy(w.source(), http.MethodGet, "/v1/projects", nil, &w.admin)
	json.Unmarshal(body, &projects)
	if st != 200 || len(projects.Projects) != 1 {
		must(fmt.Errorf("status %d", st), "projects")
	}
	w.project = projects.Projects[0].ID
	st, _ = rawProxy(w.source(), http.MethodPost, "/v1/admin/users", map[string]any{"key": randomHex(16), "spec": map[string]string{"email": userEmail}, "password": w.userPass}, &w.admin)
	if st != 200 {
		must(fmt.Errorf("status %d", st), "user create")
	}
	w.knownPass = "known-" + randomHex(12)
	for k := 1; k <= 2; k++ {
		st, _ = rawProxy(w.source(), http.MethodPost, "/v1/admin/users", map[string]any{"key": randomHex(16), "spec": map[string]string{"email": fmt.Sprintf(knownEmail, k)}, "password": w.knownPass}, &w.admin)
		if st != 200 {
			must(fmt.Errorf("status %d", st), "known user create")
		}
	}
	// enroll one node for the node-bucket measurement
	var ticket struct {
		Token string `json:"token"`
	}
	st, body = rawProxy(w.source(), http.MethodPost, "/v1/node-enrollments", map[string]any{"pool": "sec28", "key": randomHex(16), "ttl_seconds": 600}, &w.admin)
	json.Unmarshal(body, &ticket)
	if st != 200 || ticket.Token == "" {
		must(fmt.Errorf("status %d", st), "enrollment ticket")
	}
	keyPEM, csrPEM, err := nodepki.GenerateKeyCSR()
	must(err, "node csr")
	stc, raw, _, _ := direct(w.cps[0], http.MethodPost, "/v1/node-enrollments/redeem", map[string]string{"token": ticket.Token, "csr_pem": string(csrPEM)}, nil, nil)
	var identity struct {
		Cert string `json:"certificate_pem"`
	}
	json.Unmarshal([]byte(raw), &identity)
	if stc != 200 || identity.Cert == "" {
		must(fmt.Errorf("status %d", stc), "node redeem")
	}
	w.nodeCert, err = tls.X509KeyPair([]byte(identity.Cert), keyPEM)
	must(err, "node keypair")
}

func rawProxy(src, method, path string, body any, s *session) (int, []byte) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "https://"+proxyAddr+path, rd)
	req.Host = proxyAddr
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method == http.MethodPost {
		req.Header.Set("Origin", origin)
	}
	if s != nil {
		req.Header.Set("Cookie", "__Host-agents-cloud="+s.cookie)
		req.Header.Set("X-CSRF-Token", s.csrf)
	}
	resp, err := (&http.Client{Transport: transportFor(src), Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return -1, nil
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw
}

func loginLike(src, path string, body map[string]string) (result, session) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, "https://"+proxyAddr+path, bytes.NewReader(b))
	req.Host = proxyAddr
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", origin)
	start := time.Now()
	resp, err := (&http.Client{Transport: transportFor(src), Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return result{status: -1}, session{}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var parsed struct {
		CSRF  string `json:"csrf"`
		Error string `json:"error"`
	}
	json.Unmarshal(raw, &parsed)
	var s session
	for _, c := range resp.Cookies() {
		if c.Name == "__Host-agents-cloud" {
			s.cookie = c.Value
		}
	}
	s.csrf = parsed.CSRF
	bk, _ := strconv.Atoi(resp.Header.Get("Sec28-Backend"))
	return result{status: resp.StatusCode, err: parsed.Error, latency: time.Since(start), backend: bk, retry: resp.Header.Get("Retry-After")}, s
}

// loginPinned sends one password login from src, pinned to backend pin (0 = round-robin).
func loginPinned(src, email, password string, pin int) result {
	body, _ := json.Marshal(map[string]string{"email": email, "password": password})
	req, _ := http.NewRequest(http.MethodPost, "https://"+proxyAddr+"/v1/login", bytes.NewReader(body))
	req.Host = proxyAddr
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", origin)
	if pin > 0 {
		req.Header.Set(pinHeader, strconv.Itoa(pin))
	}
	start := time.Now()
	resp, err := (&http.Client{Transport: transportFor(src), Timeout: 30 * time.Second}).Do(req)
	r := result{status: -1, latency: time.Since(start), backend: pin}
	if err != nil {
		return r
	}
	defer resp.Body.Close()
	var p struct {
		Error string `json:"error"`
	}
	json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&p)
	r.status, r.err, r.retry = resp.StatusCode, p.Error, resp.Header.Get("Retry-After")
	r.backend, _ = strconv.Atoi(resp.Header.Get("Sec28-Backend"))
	return r
}

// ---------- measurement ----------

type outcome struct {
	Name          string                    `json:"name"`
	Class         string                    `json:"class"`
	Tier          string                    `json:"tier"`
	Topology      string                    `json:"topology"`
	Sent          int                       `json:"sent"`
	Admitted      int                       `json:"admitted"`
	Refused       int                       `json:"refused"`
	Other         map[string]int            `json:"other,omitempty"`
	ElapsedS      float64                   `json:"elapsed_s"`
	Burst         float64                   `json:"burst"`
	PerSecond     float64                   `json:"per_second"`
	BoundShared   float64                   `json:"bound_if_shared"`
	BoundPerProc  float64                   `json:"bound_if_per_process"`
	PerBackend    map[string]map[string]int `json:"per_backend"`
	Latency       map[string]latencyStats   `json:"latency_ms"`
	RetryAfter    map[string]int            `json:"retry_after_values,omitempty"`
	Verdict       string                    `json:"verdict"`
	Note          string                    `json:"note,omitempty"`
	FirstRefusals []string                  `json:"first_refusal_codes,omitempty"`
}

type latencyStats struct {
	N   int     `json:"n"`
	P50 float64 `json:"p50"`
	P90 float64 `json:"p90"`
	P99 float64 `json:"p99"`
	Max float64 `json:"max"`
}

func stats(ds []time.Duration) latencyStats {
	if len(ds) == 0 {
		return latencyStats{}
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	q := func(p float64) float64 {
		i := int(p*float64(len(ds))+0.999999) - 1
		if i < 0 {
			i = 0
		}
		if i >= len(ds) {
			i = len(ds) - 1
		}
		return float64(ds[i].Microseconds()) / 1000
	}
	return latencyStats{N: len(ds), P50: q(0.5), P90: q(0.9), P99: q(0.99), Max: float64(ds[len(ds)-1].Microseconds()) / 1000}
}

// refusedCode decides admission per scenario: a 429 with one of the given
// codes is a limiter refusal; anything else that is not a transport error is
// an admission (the request reached the route).
func summarize(o *outcome, rs []result, refusal func(result) bool, n int) {
	lat := map[string][]time.Duration{}
	o.Other = map[string]int{}
	o.RetryAfter = map[string]int{}
	o.PerBackend = map[string]map[string]int{}
	for _, r := range rs {
		o.Sent++
		bk := "b" + strconv.Itoa(r.backend)
		if o.PerBackend[bk] == nil {
			o.PerBackend[bk] = map[string]int{}
		}
		switch {
		case r.status < 0 || r.status == 502:
			o.Other[fmt.Sprintf("status_%d", r.status)]++
			o.PerBackend[bk]["error"]++
		case refusal(r):
			o.Refused++
			o.PerBackend[bk]["refused"]++
			lat["refused"] = append(lat["refused"], r.latency)
			o.RetryAfter[r.retry]++
			if len(o.FirstRefusals) < 3 {
				o.FirstRefusals = append(o.FirstRefusals, fmt.Sprintf("%d %s", r.status, r.err))
			}
		default:
			o.Admitted++
			o.PerBackend[bk]["admitted"]++
			o.Other[fmt.Sprintf("admitted_%d_%s", r.status, r.err)]++
			lat["admitted"] = append(lat["admitted"], r.latency)
		}
	}
	o.Latency = map[string]latencyStats{}
	for k, v := range lat {
		o.Latency[k] = stats(v)
	}
	o.BoundShared = o.Burst + o.PerSecond*o.ElapsedS
	o.BoundPerProc = float64(n) * (o.Burst + o.PerSecond*o.ElapsedS)
	shared := float64(o.Admitted) <= o.BoundShared+0.5
	switch {
	case o.Tier == "shared" && shared:
		o.Verdict = "shared: admitted within one budget"
	case o.Tier == "shared":
		o.Verdict = "FAIL: shared class admitted more than one budget"
	case float64(o.Admitted) > o.BoundShared+0.5:
		o.Verdict = "per-process: admitted more than one budget (as documented)"
	default:
		o.Verdict = "per-process tier not exceeded by this load"
	}
	if e := errored(o); e > 0 {
		o.Verdict = fmt.Sprintf("INCONCLUSIVE: %d transport errors or 502 responses; %s", e, o.Verdict)
	}
}

// errored counts requests that reached no backend (transport error or proxy
// 502). They are neither admitted nor refused, so a scenario with any of them
// proves nothing about the limiter.
func errored(o *outcome) int {
	n := 0
	for k, v := range o.Other {
		if strings.HasPrefix(k, "status_") {
			n += v
		}
	}
	return n
}

func is429(codes ...string) func(result) bool {
	return func(r result) bool {
		if r.status != 429 {
			return false
		}
		for _, c := range codes {
			if r.err == c {
				return true
			}
		}
		return false
	}
}

// run fires total requests with the given concurrency; fn(i) performs request i.
func run(total, conc int, fn func(i int) result) ([]result, float64) {
	out := make([]result, total)
	var next atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1) - 1)
				if i >= total {
					return
				}
				out[i] = fn(i)
			}
		}()
	}
	wg.Wait()
	return out, time.Since(start).Seconds()
}

func (w *world) settle(d time.Duration) { time.Sleep(d); w.proxy.reset() }

// ---------- scenarios ----------

func (w *world) scenarios() []outcome {
	var out []outcome
	want := map[string]bool{}
	for _, s := range strings.Split(*only, ",") {
		if s != "" {
			want[s] = true
		}
	}
	add := func(name string, f func() []outcome) {
		if len(want) > 0 && !want[name] {
			return
		}
		fmt.Fprintf(os.Stderr, "sec28: scenario %s\n", name)
		out = append(out, f()...)
	}
	n := len(w.cps)
	try := is429("try_later")

	// S1 login_address: one client address, distinct unknown accounts, sequential, round-robin.
	add("login_address", func() []outcome {
		src := w.source()
		rs, el := run(30, 1, func(i int) result {
			return loginPinned(src, fmt.Sprintf("nobody-%d-%s@sec28.test", i, randomHex(3)), badPass, 0)
		})
		o := outcome{Name: "S1 login_address", Class: "login_address", Tier: "shared", Topology: "one address, 30 sequential password logins with distinct unknown accounts, round-robin proxy", ElapsedS: el, Burst: 10, PerSecond: 1}
		summarize(&o, rs, try, n)
		w.settle(2 * time.Second)
		return []outcome{o}
	})

	// S2 login_account: one existing account, distinct addresses, sequential.
	var accountDrained time.Time
	add("login_account", func() []outcome {
		rs, el := run(30, 1, func(i int) result {
			return loginPinned(w.source(), userEmail, badPass, 0)
		})
		accountDrained = time.Now()
		o := outcome{Name: "S2 login_account", Class: "login_account", Tier: "shared", Topology: "one existing account, 30 sequential wrong-password logins, each from a new address, round-robin proxy", ElapsedS: el, Burst: 6, PerSecond: 0.1}
		summarize(&o, rs, try, n)
		// S2b: the right password from fresh addresses on every backend is refused (cluster-wide lockout).
		var rb []result
		for b := 1; b <= n; b++ {
			rb = append(rb, loginPinned(w.source(), userEmail, w.userPass, b))
		}
		o2 := outcome{Name: "S2b login_account lockout", Class: "login_account", Tier: "shared", Topology: "right password, fresh address, pinned to each backend, right after S2", ElapsedS: time.Since(accountDrained).Seconds(), Burst: 0, PerSecond: 0.1, Note: "bound = refill since the drain; documented cluster-wide account lockout"}
		summarize(&o2, rb, try, n)
		return []outcome{o, o2}
	})

	// S4 redeem_address: one address, bogus redeem tokens, sequential via proxy.
	add("redeem_address", func() []outcome {
		src := w.source()
		rs, el := run(30, 1, func(i int) result {
			return viaProxy(src, http.MethodPost, "/v1/node-enrollments/redeem", map[string]string{"token": randomHex(16), "csr_pem": "x"}, nil, 0)
		})
		o := outcome{Name: "S4 redeem_address", Class: "redeem_address", Tier: "shared", Topology: "one address, 30 sequential enrollment redeems with unknown tokens, round-robin proxy", ElapsedS: el, Burst: 10, PerSecond: 1}
		summarize(&o, rs, try, n)
		w.settle(time.Second)
		return []outcome{o}
	})

	// S5 ticket_issue: one user, enrollment tickets, concurrency 6.
	var ticketDrained time.Time
	add("ticket_issue", func() []outcome {
		srcs := []string{w.source(), w.source(), w.source()}
		rs, el := run(150, 6, func(i int) result {
			return viaProxy(srcs[i%3], http.MethodPost, "/v1/node-enrollments", map[string]any{"pool": "sec28", "key": randomHex(16), "ttl_seconds": 60}, &w.admin, 0)
		})
		ticketDrained = time.Now()
		o := outcome{Name: "S5 ticket_issue", Class: "ticket_issue", Tier: "shared", Topology: "one admin, 150 enrollment-ticket issues, 6 concurrent, 3 addresses, round-robin proxy", ElapsedS: el, Burst: 60, PerSecond: 1}
		summarize(&o, rs, is429("rate_limited:user"), n)
		return []outcome{o}
	})

	// S6 project_mutation: one user, machine create with an invalid body (charged before the route).
	var mutationDrained time.Time
	add("project_mutation", func() []outcome {
		srcs := []string{w.source(), w.source(), w.source()}
		rs, el := run(90, 6, func(i int) result {
			return viaProxy(srcs[i%3], http.MethodPost, "/v1/projects/"+w.project+"/machines", map[string]any{}, &w.admin, 0)
		})
		mutationDrained = time.Now()
		o := outcome{Name: "S6 project_mutation", Class: "project_mutation", Tier: "shared", Topology: "one admin, 90 machine-create requests (invalid body: the route refuses after the charge), 6 concurrent, round-robin proxy", ElapsedS: el, Burst: 30, PerSecond: 0.5}
		summarize(&o, rs, is429("rate_limited:user"), n)
		return []outcome{o}
	})

	// S3 restart: stop backend 2, start it again, probe the drained budgets on it.
	add("restart", func() []outcome {
		restartStart := time.Now()
		w.cps[1].stop()
		w.cps[1].start()
		restartS := time.Since(restartStart).Seconds()
		var res []outcome
		var rl []result
		for i := 0; i < 3; i++ {
			rl = append(rl, loginPinned(w.source(), userEmail, badPass, 2))
		}
		if !accountDrained.IsZero() {
			o := outcome{Name: "S3a restart login_account", Class: "login_account", Tier: "shared", Topology: fmt.Sprintf("backend 2 restarted (%.1f s); 3 wrong-password logins for the S2 account, fresh addresses, pinned to backend 2", restartS), ElapsedS: time.Since(accountDrained).Seconds(), Burst: 0, PerSecond: 0.1, Note: "a fresh in-process budget alone would admit 6"}
			summarize(&o, rl, try, n)
			res = append(res, o)
		}
		if !mutationDrained.IsZero() {
			el := time.Since(mutationDrained).Seconds()
			rs, _ := run(10, 1, func(i int) result {
				return viaProxy(w.source(), http.MethodPost, "/v1/projects/"+w.project+"/machines", map[string]any{}, &w.admin, 2)
			})
			o := outcome{Name: "S3b restart project_mutation", Class: "project_mutation", Tier: "shared", Topology: "10 machine-create requests pinned to the restarted backend 2 after S6", ElapsedS: el, Burst: 0, PerSecond: 0.5, Note: "a fresh in-process budget alone would admit 10 of 10"}
			summarize(&o, rs, is429("rate_limited:user"), n)
			res = append(res, o)
		}
		if !ticketDrained.IsZero() {
			el := time.Since(ticketDrained).Seconds()
			rs, _ := run(30, 1, func(i int) result {
				return viaProxy(w.source(), http.MethodPost, "/v1/node-enrollments", map[string]any{"pool": "sec28", "key": randomHex(16), "ttl_seconds": 60}, &w.admin, 2)
			})
			o := outcome{Name: "S3c restart ticket_issue", Class: "ticket_issue", Tier: "shared", Topology: "30 enrollment-ticket issues pinned to the restarted backend 2 after S5 (sequential)", ElapsedS: el, Burst: 0, PerSecond: 1, Note: "bound = refill since the S5 drain plus this run; a fresh in-process budget alone would admit 30 of 30"}
			summarize(&o, rs, is429("rate_limited:user"), n)
			res = append(res, o)
		}
		w.settle(2 * time.Second)
		return res
	})

	// P1 client bucket (anonymous, per address, per process).
	add("client", func() []outcome {
		w.settle(8 * time.Second)
		src := w.source()
		rs, el := run(900, 8, func(i int) result { return viaProxy(src, http.MethodGet, "/v1/projects", nil, nil, 0) })
		o := outcome{Name: "P1 client (anonymous, one address)", Class: "client", Tier: "per-process", Topology: "one address, 900 cookieless GET /v1/projects (401 without database), 8 concurrent, round-robin proxy", ElapsedS: el, Burst: 120, PerSecond: 20}
		summarize(&o, rs, is429("rate_limited:client"), n)
		return []outcome{o}
	})

	// P2 anonymous_global: 40 addresses, flood.
	add("anonymous_global", func() []outcome {
		w.settle(4 * time.Second)
		srcs := make([]string, 40)
		for i := range srcs {
			srcs[i] = w.source()
		}
		rs, el := run(6000, 48, func(i int) result { return viaProxy(srcs[i%40], http.MethodGet, "/v1/projects", nil, nil, 0) })
		o := outcome{Name: "P2 anonymous_global", Class: "anonymous_global", Tier: "per-process", Topology: "40 addresses, 6000 cookieless GET /v1/projects, 48 concurrent, round-robin proxy", ElapsedS: el, Burst: 400, PerSecond: 200, Note: "refusals counted are scope global; per-address client refusals are reported under other"}
		summarize(&o, rs, is429("rate_limited:global", "rate_limited:client"), n)
		return []outcome{o}
	})

	// P3 login global ceiling: distributed addresses and accounts, 2 in flight per backend (never Argon2-busy).
	add("login_global", func() []outcome {
		w.settle(8 * time.Second)
		var all []result
		var mu sync.Mutex
		var wg sync.WaitGroup
		deadline := time.Now().Add(4 * time.Second)
		start := time.Now()
		for b := 1; b <= n; b++ {
			for k := 0; k < 2; k++ {
				wg.Add(1)
				go func(b int) {
					defer wg.Done()
					for time.Now().Before(deadline) {
						r := loginPinned(w.source(), "flood-"+randomHex(6)+"@sec28.test", badPass, b)
						mu.Lock()
						all = append(all, r)
						mu.Unlock()
					}
				}(b)
			}
		}
		wg.Wait()
		o := outcome{Name: "P3 login global ceiling", Class: "login_global", Tier: "per-process", Topology: "every attempt a new address and a new unknown account; 2 in flight per backend for 4 s (below the Argon2 cap, so every 429 is the throttle)", ElapsedS: time.Since(start).Seconds(), Burst: 60, PerSecond: 10, Note: "admitted attempts each cost one Argon2 derivation"}
		summarize(&o, all, try, n)
		transports.Range(func(k, v any) bool { v.(*http.Transport).CloseIdleConnections(); transports.Delete(k); return true })
		return []outcome{o}
	})

	// P6 redeem global: distributed bogus redeems.
	add("redeem_global", func() []outcome {
		w.settle(12 * time.Second)
		rs, el := run(240, 6, func(i int) result {
			return viaProxy(w.source(), http.MethodPost, "/v1/node-enrollments/redeem", map[string]string{"token": randomHex(16), "csr_pem": "x"}, nil, 0)
		})
		o := outcome{Name: "P6 redeem global ceiling", Class: "redeem_global", Tier: "per-process", Topology: "240 enrollment redeems with unknown tokens, each from a new address, 6 concurrent, round-robin proxy", ElapsedS: el, Burst: 20, PerSecond: 2}
		summarize(&o, rs, try, n)
		return []outcome{o}
	})

	// P4 user bucket: one session, 4 addresses.
	add("user", func() []outcome {
		w.settle(4 * time.Second)
		srcs := []string{w.source(), w.source(), w.source(), w.source()}
		rs, el := run(1200, 8, func(i int) result { return viaProxy(srcs[i%4], http.MethodGet, "/v1/session", nil, &w.admin, 0) })
		o := outcome{Name: "P4 user (one session)", Class: "user", Tier: "per-process", Topology: "one admin session, 1200 GET /v1/session, 4 addresses, 8 concurrent, round-robin proxy", ElapsedS: el, Burst: 120, PerSecond: 40}
		summarize(&o, rs, is429("rate_limited:user"), n)
		return []outcome{o}
	})

	// P5 node bucket: direct mTLS to each backend.
	add("node", func() []outcome {
		w.settle(2 * time.Second)
		rs, el := run(2400, 12, func(i int) result {
			c := w.cps[i%n]
			st, raw, lat, hdr := direct(c, http.MethodPost, "/v1/nodes/commands/lifecycle-priority", []byte("{"), &w.nodeCert, nil)
			var p struct {
				Error string `json:"error"`
				Scope string `json:"scope"`
			}
			json.Unmarshal([]byte(raw), &p)
			code := p.Error
			if p.Scope != "" {
				code += ":" + p.Scope
			}
			r := result{status: st, err: code, latency: lat, backend: c.idx}
			if hdr != nil {
				r.retry = hdr.Get("Retry-After")
			}
			return r
		})
		o := outcome{Name: "P5 node (one node certificate)", Class: "node", Tier: "per-process", Topology: "one enrolled node, 2400 mTLS POST /v1/nodes/commands/lifecycle-priority (malformed body, 400 after the charge), direct round-robin over the backends, 12 concurrent", ElapsedS: el, Burst: 200, PerSecond: 50}
		summarize(&o, rs, is429("rate_limited:node"), n)
		return []outcome{o}
	})

	// P7 known-address login reserve during a distributed login flood. User k
	// completes one login from its own address pinned to backend k, so only
	// that process records the (account, address) pair. Then every backend's
	// login global ceiling is flooded and each user tries the right password
	// from the same address on every backend.
	add("login_reserve", func() []outcome {
		w.settle(10 * time.Second)
		home := map[int]string{1: w.source(), 2: w.source()}
		var learn []result
		for k := 1; k <= 2; k++ {
			learn = append(learn, loginPinned(home[k], fmt.Sprintf(knownEmail, k), w.knownPass, k))
		}
		stop := make(chan struct{})
		var flood atomic.Int64
		var wg sync.WaitGroup
		for b := 1; b <= n; b++ {
			for j := 0; j < 2; j++ {
				wg.Add(1)
				go func(b int) {
					defer wg.Done()
					for {
						select {
						case <-stop:
							return
						default:
						}
						loginPinned(w.source(), "flood-"+randomHex(6)+"@sec28.test", badPass, b)
						flood.Add(1)
					}
				}(b)
			}
		}
		time.Sleep(2 * time.Second)
		var rs []result
		var names []string
		start := time.Now()
		for k := 1; k <= 2; k++ {
			for b := 1; b <= n; b++ {
				r := loginPinned(home[k], fmt.Sprintf(knownEmail, k), w.knownPass, b)
				rs = append(rs, r)
				names = append(names, fmt.Sprintf("user %d (learned on backend %d) via backend %d: %d %s", k, k, b, r.status, r.err))
				time.Sleep(300 * time.Millisecond)
			}
		}
		el := time.Since(start).Seconds()
		close(stop)
		wg.Wait()
		o := outcome{Name: "P7 known-address login reserve under flood", Class: "login_reserve", Tier: "per-process", Topology: fmt.Sprintf("2 users each logged in once from their own address on one backend (learn statuses %d, %d); then every backend's login global ceiling flooded (2 in flight per backend, %d flood attempts) and each user tried the right password from the same address on each backend", learn[0].status, learn[1].status, flood.Load()), ElapsedS: el, Burst: 0, PerSecond: 0, Note: strings.Join(names, "; ")}
		summarize(&o, rs, is429("try_later"), n)
		o.Verdict = "reserve admitted only where the pair was learned"
		for i, r := range rs {
			k, b := i/n+1, i%n+1
			if (k == b) != (r.status == 200) {
				o.Verdict = "UNEXPECTED: see note"
			}
		}
		w.settle(10 * time.Second)
		return []outcome{o}
	})

	// S8 mismatched shared configuration on one backend (documented operator requirement).
	add("mismatch", func() []outcome {
		c := w.cps[n-1]
		c.stop()
		writeConfig(c.config, c.listen, map[string]any{"shared": map[string]any{"ticket_issue": map[string]any{"burst": 600, "per_second": 1}}})
		c.start()
		ticket := func(pin int) func(int) result {
			return func(int) result {
				return viaProxy(w.source(), http.MethodPost, "/v1/node-enrollments", map[string]any{"pool": "sec28", "key": randomHex(16), "ttl_seconds": 60}, &w.admin, pin)
			}
		}
		// Drain the admin's ticket cell through backend 1 (default burst 60).
		run(80, 4, ticket(1))
		var res []outcome
		for _, pin := range []int{1, n} {
			rs, el := run(100, 4, ticket(pin))
			burst := 60
			if pin == n {
				burst = 600
			}
			o := outcome{Name: fmt.Sprintf("S8 ticket_issue, backend %d (burst %d)", pin, burst), Class: "ticket_issue", Tier: "shared", Topology: fmt.Sprintf("backend %d of %d configured with ticket_issue burst %d (others 60); 100 tickets pinned to it after the cell was drained", n, n, 600) + fmt.Sprintf("; this run pinned to backend %d", pin), ElapsedS: el, Burst: 0, PerSecond: 1, Note: "documented: the shared limits must be equal in every process; each process charges the cell with its own configured rate"}
			summarize(&o, rs, is429("rate_limited:user"), n)
			if pin == n {
				o.Verdict = "mismatch: the process with the larger configured burst admits against the drained cell (documented requirement, not detected at startup)"
			}
			res = append(res, o)
		}
		return res
	})
	return out
}

func main() {
	flag.Parse()
	dbURL = os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dbURL == "" {
		must(errors.New("AGENTS_CLOUD_TEST_DATABASE_URL unset"), "env")
	}
	setupFiles()
	w := &world{}
	for i := 1; i <= *nProc; i++ {
		c := &cp{idx: i, listen: fmt.Sprintf("127.0.0.1:%d", 8440+i), config: filepath.Join(*workDir, fmt.Sprintf("cp%d.json", i))}
		writeConfig(c.config, c.listen, nil)
		w.cps = append(w.cps, c)
	}
	// The first process migrates the empty database; the others start after it.
	w.cps[0].start()
	for _, c := range w.cps[1:] {
		c.start()
	}
	defer func() {
		for _, c := range w.cps {
			c.stop()
		}
	}()
	w.proxy = newProxy(w.cps)
	w.bootstrap()
	w.settle(12 * time.Second) // let the setup's login/redeem/ticket charges refill
	outcomes := w.scenarios()

	db, err := sql.Open("pgx", dbURL)
	must(err, "db")
	defer db.Close()
	cells := map[string]int{}
	rows, err := db.Query(`SELECT class, count(*) FROM request_limit_cells GROUP BY class ORDER BY class`)
	if err == nil {
		for rows.Next() {
			var c, k int
			rows.Scan(&c, &k)
			cells[strconv.Itoa(c)] = k
		}
		rows.Close()
	}
	var pgVersion string
	db.QueryRow(`SHOW server_version`).Scan(&pgVersion)
	report := map[string]any{"processes": *nProc, "outcomes": outcomes, "request_limit_cells_by_class": cells, "postgres": pgVersion, "finished": time.Now().UTC().Format(time.RFC3339)}
	b, _ := json.MarshalIndent(report, "", "  ")
	must(os.WriteFile(*outPath, b, 0o600), "write result")
	fail := false
	for _, o := range outcomes {
		fmt.Printf("%-44s sent=%4d admitted=%4d refused=%4d el=%5.2fs shared<=%.0f perproc<=%.0f %s\n", o.Name, o.Sent, o.Admitted, o.Refused, o.ElapsedS, o.BoundShared, o.BoundPerProc, o.Verdict)
		// Verdicts set after summarize (P7, S8) can replace an INCONCLUSIVE one,
		// so transport errors are checked again here.
		if strings.HasPrefix(o.Verdict, "FAIL") || strings.HasPrefix(o.Verdict, "UNEXPECTED") || strings.HasPrefix(o.Verdict, "INCONCLUSIVE") || errored(&o) > 0 {
			fail = true
		}
	}
	if fail {
		os.Exit(1)
	}
}
