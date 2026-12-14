package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/scripts/lab/previewhostile"
)

const (
	runID   = "lw2-20261201-v1"
	boot    = "d7a1d856-0f6c-4926-9782-064907e41b68"
	project = "11111111111111111111111111111111"
	machine = "22222222222222222222222222222222"
	route   = "33333333333333333333333333333333"
	host    = "abcdefabcdefabcdefabcdefabcdefab.preview.test"
)

// gatewayLike is a small stand-in for the preview gateway's rules in front of
// the real hostile fixture (the real gateway runs these cases in
// internal/previewgateway/v1_hostile_fixture_test.go). flaw skips one rule.
func gatewayLike(t *testing.T, flaw string) http.Handler {
	fixture, _ := previewhostile.Handler("lw2-v1")
	guest := httptest.NewServer(fixture)
	t.Cleanup(guest.Close)
	target, _ := url.Parse(guest.URL)
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			for _, h := range []string{"Authorization", "Proxy-Authorization", "Forwarded", "X-Forwarded-For", "X-Agents-Lw2"} {
				pr.Out.Header.Del(h)
			}
			cookies := pr.In.Cookies()
			pr.Out.Header.Del("Cookie")
			for _, c := range cookies {
				if !strings.HasPrefix(c.Name, "__Host-shapebox") {
					pr.Out.AddCookie(c)
				}
			}
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
		},
		Transport: &http.Transport{MaxResponseHeaderBytes: 16 << 10, ResponseHeaderTimeout: 2 * time.Second},
		ModifyResponse: func(r *http.Response) error {
			for _, raw := range r.Header.Values("Set-Cookie") {
				if flaw != "cookies" && (strings.Contains(strings.ToLower(raw), "domain") || strings.HasPrefix(strings.ToLower(raw), "__host-shapebox") || strings.HasPrefix(strings.ToLower(raw), "shapebox")) {
					return http.ErrAbortHandler
				}
			}
			for _, k := range []string{"Clear-Site-Data", "Service-Worker-Allowed", "Alt-Svc", "Proxy-Authenticate", "WWW-Authenticate"} {
				r.Header.Del(k)
			}
			if flaw == "keep_guest" {
				// Fills in only the names the guest left out.
				for k, v := range previewhostile.SecurityHeaders {
					if r.Header.Get(k) == "" {
						r.Header.Set(k, v)
					}
				}
			} else {
				security(r.Header)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			security(w.Header())
			http.Error(w, "preview upstream unavailable", 502)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		security(w.Header())
		if r.TLS == nil || r.TLS.ServerName != host {
			http.Error(w, "invalid preview host", 421)
			return
		}
		if r.URL.Path == "/_agents/bootstrap" {
			r.ParseForm()
			if r.Method != "POST" || r.Header.Get("Origin") == "" || r.PostForm.Get("token") != "ticket-secret" {
				http.Error(w, "refused", 403)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: previewhostile.PreviewCookie, Value: "preview-secret", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			return
		}
		if c, e := r.Cookie(previewhostile.PreviewCookie); e != nil || c.Value != "preview-secret" {
			http.Error(w, "preview authorization required", 401)
			return
		}
		if r.Header.Get("Service-Worker") != "" && flaw != "sw" {
			http.Error(w, "preview service workers disabled", 403)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/_agents/") {
			http.Error(w, "invalid preview request", 405)
			return
		}
		if r.Header.Get("Sec-Fetch-Site") != "same-origin" || (r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "https://"+host) {
			http.Error(w, "preview origin refused", 403)
			return
		}
		if flaw != "dup" {
			// The proxy adds the answer's headers to the writer's (BRW-82).
			for k := range previewhostile.SecurityHeaders {
				w.Header().Del(k)
			}
		}
		proxy.ServeHTTP(dropInformational{w, flaw == "1xx"}, r)
	})
}

// security sets the gateway's security headers, replacing any guest value.
func security(h http.Header) {
	for k, v := range previewhostile.SecurityHeaders {
		h.Set(k, v)
	}
}

// dropInformational drops guest 1xx answers, as the real gateway does; keep
// forwards them (the SEC-78 regression V1 must catch).
type dropInformational struct {
	http.ResponseWriter
	keep bool
}

func (d dropInformational) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols && !d.keep {
		clear(d.ResponseWriter.Header())
		return
	}
	d.ResponseWriter.WriteHeader(code)
}

func (d dropInformational) Unwrap() http.ResponseWriter { return d.ResponseWriter }

type api struct {
	created, revoked atomic.Int32
	origin           string
}

func (a *api) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c, e := r.Cookie("__Host-shapebox"); e != nil || c.Value != "dash-cookie" || r.Header.Get("X-CSRF-Token") != "csrf" {
		http.Error(w, "unauthorized", 401)
		return
	}
	base := "/v1/projects/" + project + "/machines/" + machine + "/previews"
	switch r.URL.Path {
	case base:
		a.created.Add(1)
		w.WriteHeader(202)
		json.NewEncoder(w).Encode(map[string]any{"preview": map[string]string{"id": route}, "origin": a.origin})
	case base + "/" + route + "/bootstrap-tickets":
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]string{"ticket": "ticket-secret", "origin": a.origin})
	case base + "/" + route + "/revoke":
		a.revoked.Add(1)
		json.NewEncoder(w).Encode(map[string]string{"id": route})
	default:
		http.Error(w, "not found", 404)
	}
}

func private(t *testing.T) string {
	t.Helper()
	wd, e := os.Getwd()
	if e != nil {
		t.Fatal(e)
	}
	// A temporary macOS checkout can be reached through /var. Create
	// fixtures under the physical path so Protected sees no symlinks.
	wd, e = filepath.EvalSymlinks(wd)
	if e != nil {
		t.Fatal(e)
	}
	d, e := os.MkdirTemp(wd, ".v1-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

// previewTLS is a CA and a *.preview.test leaf for the stand-in listener.
func previewTLS(t *testing.T) (*tls.Config, []byte) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "v1 test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	caCert, _ := x509.ParseCertificate(caDER)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"*.preview.test"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leaf, caCert, &key.PublicKey, key)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: key}}, MinVersion: tls.VersionTLS13},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
}

type env struct {
	dir string
	api *api
	arg map[string]string
}

func setup(t *testing.T, flaw string) env {
	d := private(t)
	cfg, caPEM := previewTLS(t)
	pv := httptest.NewUnstartedServer(gatewayLike(t, flaw))
	pv.TLS = cfg
	pv.StartTLS()
	t.Cleanup(pv.Close)
	a := &api{origin: "https://" + host}
	dash := httptest.NewTLSServer(a)
	t.Cleanup(dash.Close)
	os.WriteFile(filepath.Join(d, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: dash.Certificate().Raw}), 0600)
	os.WriteFile(filepath.Join(d, "preview-ca.pem"), caPEM, 0600)
	state := filepath.Join(d, "state")
	os.Mkdir(state, 0700)
	b, _ := json.Marshal(map[string]any{"version": 1, "origin": dash.URL, "user_id": strings.Repeat("5", 32), "cookie": "dash-cookie",
		"csrf": "csrf", "expires_at": time.Now().Add(time.Hour)})
	os.WriteFile(filepath.Join(state, "session.json"), b, 0600)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(pv.URL, "https://"))
	return env{dir: d, api: a, arg: map[string]string{"origin": dash.URL, "ca-file": filepath.Join(d, "ca.pem"), "state-dir": state,
		"project": project, "machine": machine, "preview-connect": "127.0.0.1:" + port, "preview-ca-file": filepath.Join(d, "preview-ca.pem"),
		"receipt": filepath.Join(d, "receipt.json"), "run": runID, "boot-id": boot, "lab-confirm": "v1:" + machine + ":" + runID}}
}

func (e env) args(over map[string]string) []string {
	out := []string{}
	for k, v := range e.arg {
		if o, ok := over[k]; ok {
			v = o
		}
		if v != "-" {
			out = append(out, "--"+k+"="+v)
		}
	}
	return out
}

func (e env) receipt(t *testing.T) map[string]any {
	b, err := os.ReadFile(filepath.Join(e.dir, "receipt.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"ticket-secret", "preview-secret", "dash-cookie", "csrf"} {
		if bytes.Contains(b, []byte(secret)) {
			t.Fatal("secret in receipt", secret)
		}
	}
	var r map[string]any
	json.Unmarshal(b, &r)
	return r
}

func TestEveryCaseAgainstAGatewayThatFollowsTheRules(t *testing.T) {
	previewhostile.SlowHeaders = 3 * time.Second
	e := setup(t, "")
	var out bytes.Buffer
	if code := run(e.args(nil), &out); code != 0 {
		t.Fatal(code, out.String())
	}
	r := e.receipt(t)
	if r["verdict"] != "gateway_refused_hostile_guest" || r["cases_ok"].(float64) != 15 || r["revoke_status"].(float64) != 200 {
		t.Fatal(r)
	}
	if e.api.created.Load() != 1 || e.api.revoked.Load() != 1 {
		t.Fatal("route created/revoked", e.api.created.Load(), e.api.revoked.Load())
	}
}

func TestAGatewayMissingARuleFails(t *testing.T) {
	previewhostile.SlowHeaders = 3 * time.Second
	// dup sends the security headers twice on every proxied answer (BRW-82),
	// except after a dropped 103, which clears the writer's copy.
	proxied := []string{"stripped_headers", "request_credentials_stripped", "allowed_cookie", "hsts_not_widened", "security_headers_not_weakened"}
	for flaw, failing := range map[string][]string{"cookies": {"domain_cookie_spaced", "reserved_cookie", "reserved_cookie_case"},
		"sw": {"service_worker_refused"}, "1xx": {"early_hints_cookie"}, "dup": proxied,
		"keep_guest": {"hsts_not_widened", "security_headers_not_weakened"}} {
		t.Run(flaw, func(t *testing.T) {
			e := setup(t, flaw)
			var out bytes.Buffer
			if code := run(e.args(nil), &out); code != 3 {
				t.Fatal(code, out.String())
			}
			r := e.receipt(t)
			bad := []string{}
			for _, c := range r["cases"].([]any) {
				if m := c.(map[string]any); !m["ok"].(bool) {
					bad = append(bad, m["name"].(string))
				}
			}
			if r["verdict"] != "check_FAILED" || strings.Join(bad, ",") != strings.Join(failing, ",") || e.api.revoked.Load() != 1 {
				t.Fatal(bad, r["verdict"])
			}
		})
	}
}

func TestRefusesBeforeAnyRequest(t *testing.T) {
	e := setup(t, "")
	for _, over := range []map[string]string{{"lab-confirm": "v1:" + project + ":" + runID}, {"lab-confirm": "-"}, {"boot-id": "x"},
		{"run": "lw2-20261201-"}, {"preview-connect": "192.0.2.1:443"}, {"preview-connect": "127.0.0.1"}, {"project": "-"},
		{"origin": "http://127.0.0.1:1"}, {"receipt": "-"}} {
		var out bytes.Buffer
		if code := run(e.args(over), &out); code != 2 {
			t.Fatal(over, code)
		}
	}
	os.Chmod(e.arg["preview-ca-file"], 0644)
	var out bytes.Buffer
	if code := run(e.args(nil), &out); code != 2 || e.api.created.Load() != 0 {
		t.Fatal("refused run touched the API")
	}
}

func TestCaseRequestsCarryOnlyTheirOwnHeaders(t *testing.T) {
	for _, c := range previewhostile.Cases() {
		r, err := c.NewRequest("https://"+host, "s")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(r.Header.Get("Cookie"), previewhostile.PreviewCookie+"=s") || r.Header.Get("Sec-Fetch-Site") == "" {
			t.Fatal(c.Name, r.Header)
		}
	}
	if got := previewhostile.Judge(previewhostile.Case{Name: "x", Status: 403}, 403, 1, ""); got.OK {
		t.Fatal("a refused request that reached the guest passed")
	}
	if got := previewhostile.Judge(previewhostile.Case{Name: "x", Status: 200, Reached: true}, 200, 0, ""); got.OK {
		t.Fatal("a case that never reached the guest passed")
	}
}
