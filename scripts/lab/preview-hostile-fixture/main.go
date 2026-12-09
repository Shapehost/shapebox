// preview-hostile-fixture is an explicitly installed lab guest program for fault
// matrix V1 (BRW-23 hostile guest; docs/runbooks/m3-fault-drivers-p1-s1-v1-n1.md),
// never a product service. It listens only on 127.0.0.1:8080 inside one fixture
// guest and answers fixed paths the way a hostile preview application would:
// cookies the gateway must refuse, headers it must strip, an informational
// answer carrying a cookie, oversized and slow headers. /hits reports how many
// requests reached each path, so the client can show that the gateway refused
// a request before it reached the guest. It reads no file and runs no command.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/scripts/lab/previewhostile"
)

func run(ctx context.Context, marker string) error {
	h, err := previewhostile.Handler(marker)
	if err != nil {
		return err
	}
	// No user-supplied listener address, forwarding target or filesystem path.
	l, err := net.Listen("tcp4", "127.0.0.1:8080")
	if err != nil {
		return err
	}
	defer l.Close()
	server := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10, BaseContext: func(net.Listener) context.Context { return ctx }}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	if err = server.Serve(l); err == http.ErrServerClosed {
		return nil
	}
	return err
}

func main() {
	marker := flag.String("marker", "", "fixture marker [A-Za-z0-9_-]{1,64}")
	lifetime := flag.Duration("lifetime", 15*time.Minute, "exit after this long (1m..30m)")
	flag.Parse()
	if flag.NArg() != 0 || *lifetime < time.Minute || *lifetime > 30*time.Minute {
		fmt.Fprintln(os.Stderr, "invalid arguments")
		os.Exit(2)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	ctx, done := context.WithTimeout(ctx, *lifetime)
	defer done()
	if err := run(ctx, *marker); err != nil {
		fmt.Fprintln(os.Stderr, "fixture failed")
		os.Exit(1)
	}
}
