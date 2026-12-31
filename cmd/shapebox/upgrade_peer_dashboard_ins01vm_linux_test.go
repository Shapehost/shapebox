//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/userclient"
)

const (
	ins01LocalDashboard = "127.0.0.1:17443"
	ins01Private        = "/root/operator/private"
	ins01Archive        = "/root/operator/archive"
	ins01Admin          = "ins01-operator@example.test"
)

// Keep the signed control plane and the operator's state bound to the
// reviewed HTTPS origin. Forward only that fixed loopback endpoint. The
// dashboard TLS stream stays intact inside a separately pinned tunnel.
func (l *ins01Link) dashboard(ctx context.Context) (net.Listener, error) {
	if l.local.public.Side == ins01Installed {
		return ins01Listen(ctx, ins01Dashboard)
	}
	return net.Listen("tcp4", ins01LocalDashboard)
}

func (l *ins01Link) forwardDashboard(ctx context.Context, c net.Conn) error {
	defer c.Close()
	until, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil || c.SetDeadline(until) != nil {
		return errINS01Peer
	}
	addr := ins01Dashboard.address()
	installed := l.local.public.Side == ins01Installed
	if installed {
		if !ins01PrivatePair(c, ins01Installed) {
			return errINS01Peer
		}
		addr = ins01LocalDashboard
	} else if a, ok := c.RemoteAddr().(*net.TCPAddr); !ok || !a.IP.IsLoopback() {
		return errINS01Peer
	}
	step, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if installed {
		conn, err := l.handshake(step, c, ins01Dashboard)
		if err != nil {
			return errINS01Peer
		}
		c = conn
	}
	d, err := (&net.Dialer{}).DialContext(step, "tcp4", addr)
	if err != nil {
		return errINS01Peer
	}
	defer d.Close()
	if d.SetDeadline(until) != nil {
		return errINS01Peer
	}
	if !installed {
		if !ins01PrivatePair(d, ins01Operator) {
			return errINS01Peer
		}
		d, err = l.handshake(step, d, ins01Dashboard)
		if err != nil {
			return errINS01Peer
		}
	}
	stop := context.AfterFunc(ctx, func() { c.SetDeadline(time.Now()); d.SetDeadline(time.Now()) })
	defer stop()
	// A TLS close-notify in either direction must not truncate the reply.
	const cap = 2 << 20
	copyOne := func(dst, src net.Conn) bool {
		n, e := io.Copy(dst, io.LimitReader(src, cap+1))
		half, ok := dst.(interface{ CloseWrite() error })
		if e != nil || n == 0 || n > cap || !ok || half.CloseWrite() != nil {
			dst.SetDeadline(time.Now())
			src.SetDeadline(time.Now())
			return false
		}
		return true
	}
	done := make(chan bool, 1)
	go func() { done <- copyOne(c, d) }()
	sent, received := copyOne(d, c), <-done
	if !sent || !received {
		return errINS01Peer
	}
	return nil
}

func (l *ins01Link) withDashboard(ctx context.Context, run func(context.Context) error) error {
	listener, err := l.dashboard(ctx)
	if err != nil {
		return errINS01Peer
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	halt := context.AfterFunc(ctx, func() { listener.Close(); l.channel.SetDeadline(time.Now()) })
	defer halt()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		// The protocol uses independent HTTPS requests. Limit both the
		// lifetime count and concurrent streams on this one private link.
		slots := make(chan struct{}, 8)
		for range 128 {
			c, err := listener.Accept()
			if err != nil {
				if ctx.Err() == nil {
					cancel()
				}
				return
			}
			select {
			case slots <- struct{}{}:
			default:
				c.Close()
				cancel()
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-slots }()
				if l.forwardDashboard(ctx, c) != nil {
					cancel()
				}
			}()
		}
		cancel()
	}()
	err = run(ctx)
	ok := err == nil && ctx.Err() == nil
	cancel()
	listener.Close()
	wg.Wait()
	if !ok {
		return errINS01Peer
	}
	return nil
}

// The two newly authenticated test guests derive one disposable password
// for the normal bootstrap and login requests. It never crosses their
// control stream, appears on a command line or enters a persistent file.
func ins01FixturePassword(c *tls.Conn, pair string) (string, error) {
	s := c.ConnectionState()
	if !s.HandshakeComplete || s.Version != tls.VersionTLS13 || s.DidResume || !ins01ExpectedPin(pair) ||
		s.NegotiatedProtocol != "shapebox-ins01-"+ins01Setup.name()+"/v1" {
		return "", errINS01Peer
	}
	b, err := s.ExportKeyingMaterial("EXPORTER-shapebox-ins01-fixture-login", []byte(pair), 32)
	if err != nil {
		return "", errINS01Peer
	}
	defer clear(b)
	return hex.EncodeToString(b), nil
}

type ins01Login struct {
	Actor       string
	Certificate []byte
}

var ins01Actor = regexp.MustCompile("^[0-9a-f]{32}$")

// The launcher's one-use anonymous socket is local to the installed guest.
// The launcher performs bootstrap and keeps its own session. The operator
// always logs in separately, with an independent login event and profile.
func (l *ins01Link) bootstrap(ctx context.Context, control *net.UnixConn) (string, error) {
	var receipt struct{ Actor string }
	password, err := ins01FixturePassword(l.channel, l.local.public.Pair)
	if err != nil || ins01Send(control, struct{ Bootstrap string }{password}) != nil ||
		ins01Receive(control, &receipt) != nil || !ins01Actor.MatchString(receipt.Actor) {
		return "", errINS01Peer
	}
	raw, err := os.ReadFile("/etc/shapebox-input/tls.pem")
	if err != nil || !ins01DashboardCA(raw) || ins01Send(l.channel, ins01Login{receipt.Actor, raw}) != nil {
		return "", errINS01Peer
	}
	var reply struct{ Login string }
	if ins01Receive(l.channel, &reply) != nil || reply.Login != receipt.Actor || ctx.Err() != nil {
		return "", errINS01Peer
	}
	return receipt.Actor, nil
}

func ins01DashboardCA(raw []byte) bool {
	if len(raw) == 0 || len(raw) > 8192 {
		return false
	}
	b, rest := pem.Decode(raw)
	if b == nil || len(rest) != 0 || b.Type != "CERTIFICATE" || len(b.Headers) != 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil || leaf.VerifyHostname("127.0.0.1") != nil {
		return false
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "127.0.0.1"})
	return err == nil
}

func ins01Profile() userclient.Config {
	return userclient.Config{Origin: ins01Origin, CAFile: ins01Private + "/dashboard.pem", StateDirectory: ins01Private + "/profile"}
}

func (l *ins01Link) login(ctx context.Context) (string, error) {
	var request ins01Login
	if ins01Receive(l.channel, &request) != nil || !ins01Actor.MatchString(request.Actor) || !ins01DashboardCA(request.Certificate) {
		return "", errINS01Peer
	}
	cfg := ins01Profile()
	f, err := os.OpenFile(cfg.CAFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", errINS01Peer
	}
	n, err := f.Write(request.Certificate)
	if f.Close() != nil || err != nil || n != len(request.Certificate) {
		return "", errINS01Peer
	}
	password, err := ins01FixturePassword(l.channel, l.local.public.Pair)
	if err != nil {
		return "", errINS01Peer
	}
	client, err := userclient.Open(cfg)
	if err != nil {
		return "", errINS01Peer
	}
	defer client.Close()
	if client.Login(ctx, ins01Admin, password) != nil {
		return "", errINS01Peer
	}
	raw, err := client.Session(ctx)
	defer clear(raw)
	var session struct {
		User struct {
			ID            string `json:"id"`
			PlatformAdmin bool   `json:"platform_admin"`
		} `json:"user"`
	}
	if err != nil || json.Unmarshal(raw, &session) != nil || session.User.ID != request.Actor || !session.User.PlatformAdmin ||
		ctx.Err() != nil || ins01Send(l.channel, struct{ Login string }{request.Actor}) != nil {
		return "", errINS01Peer
	}
	return request.Actor, nil
}
