//go:build linux && (amd64 || arm64)

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/ccycv/agents-cloud/internal/guestdesktopbridge"
	"github.com/ccycv/agents-cloud/internal/guestprotocol"
)

func main() {
	port := flag.Uint("port", 1024, "guest vsock control port")
	shutdown := flag.Bool("firecracker-shutdown", false, "enable bounded shutdown for a qualified systemd guest")
	desktop := flag.Bool("desktop", false, "run the fixed supervised guest desktop service")
	flag.Parse()
	if *desktop {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := guestdesktopbridge.RunSupervised(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "desktop service unavailable")
			os.Exit(1)
		}
		return
	}
	if *port == 0 || uint64(*port) >= uint64(^uint32(0)) {
		fmt.Fprintln(os.Stderr, "invalid port")
		os.Exit(2)
	}
	listener, err := guestprotocol.ListenVSock(uint32(*port))
	if err != nil {
		fmt.Fprintln(os.Stderr, "vsock listen:", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	serve := guestprotocol.Serve
	if *shutdown {
		serve = guestprotocol.ServeWithFirecrackerShutdown
	}
	if err := serve(ctx, listener); err != nil {
		fmt.Fprintln(os.Stderr, "guest service:", err)
		os.Exit(1)
	}
}
