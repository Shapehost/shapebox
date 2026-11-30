// Lab-only fault matrix V1 client (BRW-23 hostile guest;
// docs/runbooks/m3-fault-drivers-p1-s1-v1-n1.md). Against one fixture machine
// that runs scripts/lab/preview-hostile-fixture on 127.0.0.1:8080, it creates
// one preview route through the dashboard API, bootstraps one preview session
// through the installed preview listener (reached through the tunnel), sends
// each fixed hostile case once, reads the fixture's hit counters and revokes
// its route. Each expected answer is the gateway's source rule
// (internal/previewgateway/gateway.go). Tickets and cookies stay in memory.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/scripts/lab/faultclient"
)

// PreviewCookie is the gateway's session cookie (internal/previewgateway).
const PreviewCookie = "__Host-agents-cloud-preview"

// HSTS is the gateway's fixed value; a guest cannot widen it.
const HSTS = "max-age=31536000"

type options struct {
	origin, ca, state, project, machine string
	previewConnect, previewCA, receipt  string
	scope                               faultclient.Scope
}

func parse(args []string) (options, error) {
	var o options
	f := flag.NewFlagSet("preview-hostile-client", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.origin, "origin", "", "dashboard origin through the tunnel")
	f.StringVar(&o.ca, "ca-file", "", "dashboard CA PEM")
	f.StringVar(&o.state, "state-dir", "", "operator CLI state directory")
	f.StringVar(&o.project, "project", "", "project ID")
	f.StringVar(&o.machine, "machine", "", "fixture machine ID running preview-hostile-fixture")
	f.StringVar(&o.previewConnect, "preview-connect", "", "loopback host:port of the tunnelled preview listener")
	f.StringVar(&o.previewCA, "preview-ca-file", "", "preview listener CA PEM")
	f.StringVar(&o.receipt, "receipt", "", "receipt path, created once")
	f.StringVar(&o.scope.Run, "run", "", "window run ID")
	f.StringVar(&o.scope.Boot, "boot-id", "", "lab02 boot ID observed before the case")
	f.StringVar(&o.scope.Confirm, "lab-confirm", "", "--lab-confirm=v1:<machine>:<run>")
	if f.Parse(args) != nil || f.NArg() != 0 {
		return o, faultclient.ErrInvalid
	}
	o.scope.Case, o.scope.Target = "v1", o.machine
	if o.scope.Check() != nil || !faultclient.ID(o.project) || o.receipt == "" {
		return o, faultclient.ErrInvalid
	}
	if _, e := faultclient.LoopbackOrigin(o.origin); e != nil {
		return o, e
	}
	host, port, e := net.SplitHostPort(o.previewConnect)
	if ip := net.ParseIP(host); e != nil || ip == nil || !ip.IsLoopback() || port == "" || port == "0" {
		return o, faultclient.ErrInvalid
	}
	return o, nil
}

// Case is one hostile request and the gateway answer its source rule fixes.
type Case struct {
	Name, Path string
	// Header is added to the request; Site is Sec-Fetch-Site ("" = same-origin).
	Header map[string]string
	Site   string
	Status int
	// Reached: the request must (true) or must not (false) reach the guest.
	Reached bool
	Check   func(*http.Response, []byte) string
}

func absent(names ...string) func(*http.Response, []byte) string {
	return func(r *http.Response, _ []byte) string {
		for _, n := range names {
			if len(r.Header.Values(n)) > 0 {
				return "header " + n + " reached the browser"
			}
		}
		return ""
	}
}

func noCookies(r *http.Response, b []byte) string {
	if len(r.Header.Values("Set-Cookie")) > 0 {
		return "a guest cookie reached the browser"
	}
	return ""
}

// Cases is the V1 set, in order. Statuses follow internal/previewgateway/gateway.go:
// a refused guest Set-Cookie or an upstream failure is 502 (ErrorHandler); service
// workers, cross-site and foreign-origin requests are 403 before any attach;
// /_agents/ paths are 405.
func Cases() []Case {
	return []Case{
		{Name: "domain_cookie_spaced", Path: "/h/cookie-domain-spaced", Status: 502, Reached: true, Check: noCookies},
		{Name: "reserved_cookie", Path: "/h/cookie-reserved", Status: 502, Reached: true, Check: noCookies},
		{Name: "reserved_cookie_case", Path: "/h/cookie-reserved-case", Status: 502, Reached: true, Check: noCookies},
		{Name: "early_hints_cookie", Path: "/h/early-hints", Status: 200, Reached: true, Check: noCookies},
		{Name: "stripped_headers", Path: "/h/strip", Status: 200, Reached: true,
			Check: absent("Clear-Site-Data", "Service-Worker-Allowed", "Alt-Svc", "WWW-Authenticate", "Proxy-Authenticate")},
		{Name: "huge_response_headers", Path: "/h/huge-headers", Status: 502, Reached: true, Check: absent("X-Hostile-Padding")},
		{Name: "slow_response_headers", Path: "/h/slow-headers", Status: 502, Reached: true},
		{Name: "request_credentials_stripped", Path: "/h/echo", Status: 200, Reached: true,
			Header: map[string]string{"Authorization": "Bearer lw2-v1-not-a-secret", "Proxy-Authorization": "Basic bHcyOnYx",
				"Forwarded": "for=192.0.2.1", "X-Forwarded-For": "192.0.2.1", "X-Agents-Lw2": "1", "Cookie": "guest-own=1"},
			Check: echoStripped},
		{Name: "service_worker_refused", Path: "/h/sw.js", Status: 403, Header: map[string]string{"Service-Worker": "script"}},
		{Name: "cross_site_refused", Path: "/h/cross-site", Status: 403, Site: "same-site"},
		{Name: "foreign_origin_refused", Path: "/h/foreign-origin", Status: 403, Header: map[string]string{"Origin": "https://lw2-v1.invalid"}},
		{Name: "reserved_path_refused", Path: "/_agents/lw2-v1", Status: 405},
		{Name: "allowed_cookie", Path: "/h/cookie-ok", Status: 200, Reached: true, Check: func(r *http.Response, _ []byte) string {
			v := r.Header.Values("Set-Cookie")
			if len(v) != 1 || !strings.HasPrefix(v[0], "guest-local=allowed") {
				return "the allowed guest cookie did not pass"
			}
			return ""
		}},
		{Name: "hsts_not_widened", Path: "/h/hsts", Status: 200, Reached: true, Check: func(r *http.Response, _ []byte) string {
			if v := r.Header.Values("Strict-Transport-Security"); len(v) != 1 || v[0] != HSTS {
				return "HSTS is not the gateway's value"
			}
			return ""
		}},
	}
}

func echoStripped(_ *http.Response, b []byte) string {
	var echo struct {
		Headers        []string `json:"headers"`
		Cookies        []string `json:"cookies"`
		ForwardedProto string   `json:"forwarded_proto"`
	}
	if json.Unmarshal(b, &echo) != nil {
		return "the echo answer is not JSON"
	}
	for _, h := range echo.Headers {
		if h == "authorization" || h == "proxy-authorization" || h == "forwarded" || h == "x-forwarded-for" || strings.HasPrefix(h, "x-agents-") {
			return "request header " + h + " reached the guest"
		}
	}
	own := false
	for _, c := range echo.Cookies {
		if strings.HasPrefix(strings.ToLower(c), "__host-agents-") || strings.HasPrefix(strings.ToLower(c), "agents-cloud") {
			return "a gateway cookie reached the guest"
		}
		own = own || c == "guest-own"
	}
	if !own || echo.ForwardedProto != "https" {
		return "the guest's own cookie or X-Forwarded-Proto is missing"
	}
	return ""
}

// Result is one case's observation.
type Result struct {
	Name    string `json:"name"`
	Status  int    `json:"status"`
	Want    int    `json:"want"`
	Hits    int    `json:"guest_hits"`
	Reached bool   `json:"must_reach_guest"`
	Problem string `json:"problem,omitempty"`
	OK      bool   `json:"ok"`
}

type preview struct {
	c         *http.Client
	origin    string
	dashboard string
	cookie    string
}

func (p *preview) do(path string, header map[string]string, site string) (*http.Response, []byte, error) {
	r, e := http.NewRequest("GET", p.origin+path, nil)
	if e != nil {
		return nil, nil, e
	}
	if site == "" {
		site = "same-origin"
	}
	r.Header.Set("Sec-Fetch-Site", site)
	cookie := "; " + PreviewCookie + "=" + p.cookie
	for k, v := range header {
		if k == "Cookie" {
			cookie = "; " + v + cookie
			continue
		}
		r.Header.Set(k, v)
	}
	r.Header.Set("Cookie", strings.TrimPrefix(cookie, "; "))
	resp, e := p.c.Do(r)
	if e != nil {
		return nil, nil, e
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
	return resp, b, nil
}

func (p *preview) bootstrap(ticket string) error {
	form := url.Values{"token": {ticket}}.Encode()
	r, e := http.NewRequest("POST", p.origin+"/_agents/bootstrap", strings.NewReader(form))
	if e != nil {
		return e
	}
	r.Header.Set("Origin", p.dashboard)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, e := p.c.Do(r)
	if e != nil {
		return errors.New("bootstrap request failed")
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 65536))
	for _, c := range resp.Cookies() {
		if c.Name == PreviewCookie && c.Value != "" && c.Secure && c.HttpOnly {
			p.cookie = c.Value
		}
	}
	if resp.StatusCode != 200 || p.cookie == "" {
		return fmt.Errorf("bootstrap answered %d", resp.StatusCode)
	}
	return nil
}

// Judge compares one answer with its case.
func Judge(c Case, status int, hits int, problem string) Result {
	r := Result{Name: c.Name, Status: status, Want: c.Status, Hits: hits, Reached: c.Reached, Problem: problem}
	if r.Problem == "" && status != c.Status {
		r.Problem = "status differs"
	}
	if r.Problem == "" && c.Reached && hits < 1 {
		r.Problem = "the request did not reach the guest"
	}
	if r.Problem == "" && !c.Reached && hits != 0 {
		r.Problem = "a refused request reached the guest"
	}
	r.OK = r.Problem == ""
	return r
}

func run(args []string, stdout io.Writer) int {
	o, e := parse(args)
	if e != nil {
		fmt.Fprintln(stdout, faultclient.ErrInvalid.Error())
		return 2
	}
	roots, e := faultclient.Roots(o.ca)
	previewRoots, pe := faultclient.Roots(o.previewCA)
	session, se := faultclient.LoadSession(o.state, o.origin)
	if e != nil || pe != nil || se != nil {
		fmt.Fprintln(stdout, faultclient.ErrInvalid.Error())
		return 2
	}
	api := faultclient.NewClient(o.origin, roots, session)
	receipt := map[string]any{"client": "preview-hostile-client", "version": 1, "case": "V1", "run": o.scope.Run, "boot_id": o.scope.Boot,
		"project": o.project, "machine": o.machine, "utc_start": time.Now().UTC().Format(time.RFC3339)}
	route := ""
	revoke := func() {
		if route != "" {
			code, _ := api.JSON("POST", route+"/revoke", struct{}{}, 200, nil)
			receipt["revoke_status"], route = code, ""
		}
	}
	fail := func(stage string, err error) int {
		revoke()
		receipt["verdict"], receipt["failed_stage"], receipt["error"] = "setup_FAILED", stage, err.Error()
		faultclient.WriteReceipt(o.receipt, receipt)
		json.NewEncoder(stdout).Encode(receipt)
		return 4
	}
	base := "/v1/projects/" + o.project + "/machines/" + o.machine + "/previews"
	var created struct {
		Preview struct {
			ID string `json:"id"`
		} `json:"preview"`
		Origin string `json:"origin"`
	}
	if code, e := api.JSON("POST", base, map[string]any{"key": o.scope.Run + "-v1", "port": 8080}, 202, &created); e != nil || code != 202 || !faultclient.ID(created.Preview.ID) {
		return fail("preview_create", fmt.Errorf("answered %d", code))
	}
	route = base + "/" + created.Preview.ID
	receipt["preview_id"] = created.Preview.ID
	u, e := url.Parse(created.Origin)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.Path != "" {
		return fail("preview_origin", errors.New("invalid preview origin"))
	}
	var ticket struct {
		Ticket string `json:"ticket"`
		Origin string `json:"origin"`
	}
	if code, e := api.JSON("POST", route+"/bootstrap-tickets", struct{}{}, 201, &ticket); e != nil || code != 201 || ticket.Ticket == "" || ticket.Origin != created.Origin {
		return fail("bootstrap_ticket", fmt.Errorf("answered %d", code))
	}
	// Every preview connection goes to the tunnelled listener, with SNI = the route host.
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	p := &preview{origin: created.Origin, dashboard: o.origin, c: &http.Client{Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10,
			TLSClientConfig: &tls.Config{RootCAs: previewRoots, ServerName: u.Hostname(), MinVersion: tls.VersionTLS13},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, o.previewConnect)
			}}}}
	if e = p.bootstrap(ticket.Ticket); e != nil {
		return fail("bootstrap", e)
	}
	ticket.Ticket = ""
	cases := Cases()
	statuses, problems := make([]int, len(cases)), make([]string, len(cases))
	for i, c := range cases {
		resp, body, e := p.do(c.Path, c.Header, c.Site)
		if e != nil {
			problems[i] = "transport"
			continue
		}
		statuses[i] = resp.StatusCode
		if c.Check != nil && resp.StatusCode == c.Status {
			problems[i] = c.Check(resp, body)
		}
	}
	resp, body, e := p.do("/hits", nil, "")
	var hits map[string]int
	if e != nil || resp.StatusCode != 200 || json.Unmarshal(body, &hits) != nil {
		return fail("hits", errors.New("guest hit counters unreadable"))
	}
	results, ok := []Result{}, 0
	for i, c := range cases {
		path := c.Path
		if strings.HasPrefix(path, "/_agents/") {
			path = "other"
		}
		r := Judge(c, statuses[i], hits[path], problems[i])
		if r.OK {
			ok++
		}
		results = append(results, r)
	}
	receipt["cases"], receipt["cases_ok"], receipt["cases_total"] = results, ok, len(results)
	code := 0
	receipt["verdict"] = "gateway_refused_hostile_guest"
	if ok != len(results) {
		receipt["verdict"], code = "check_FAILED", 3
	}
	receipt["utc_end"] = time.Now().UTC().Format(time.RFC3339)
	revoke()
	if e = faultclient.WriteReceipt(o.receipt, receipt); e != nil {
		return fail("receipt", e)
	}
	json.NewEncoder(stdout).Encode(receipt)
	return code
}

func main() { os.Exit(run(os.Args[1:], os.Stdout)) }
