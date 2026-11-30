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
	"github.com/ccycv/agents-cloud/scripts/lab/previewhostile"
)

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
	f.StringVar(&o.scope.Confirm, "lab-confirm", "", "exactly v1:<machine>:<run>")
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

type preview struct {
	c         *http.Client
	origin    string
	dashboard string
	cookie    string
}

func (p *preview) do(c previewhostile.Case) (*http.Response, []byte, error) {
	r, e := c.NewRequest(p.origin, p.cookie)
	if e != nil {
		return nil, nil, e
	}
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
		if c.Name == previewhostile.PreviewCookie && c.Value != "" && c.Secure && c.HttpOnly {
			p.cookie = c.Value
		}
	}
	if resp.StatusCode != 200 || p.cookie == "" {
		return fmt.Errorf("bootstrap answered %d", resp.StatusCode)
	}
	return nil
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
	cases := previewhostile.Cases()
	statuses, problems := make([]int, len(cases)), make([]string, len(cases))
	for i, c := range cases {
		resp, body, e := p.do(c)
		if e != nil {
			problems[i] = "transport"
			continue
		}
		statuses[i] = resp.StatusCode
		if c.Check != nil && resp.StatusCode == c.Status {
			problems[i] = c.Check(resp, body)
		}
	}
	resp, body, e := p.do(previewhostile.Case{Path: "/hits"})
	var hits map[string]int
	if e != nil || resp.StatusCode != 200 || json.Unmarshal(body, &hits) != nil {
		return fail("hits", errors.New("guest hit counters unreadable"))
	}
	results, ok := []previewhostile.Result{}, 0
	for i, c := range cases {
		r := previewhostile.Judge(c, statuses[i], hits[c.HitsPath()], problems[i])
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
