//go:build linux && (amd64 || arm64)

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/ccycv/agents-cloud/internal/guestprotocol"
)

func main() {
	port := flag.Uint("port", 1024, "guest vsock control port")
	flag.Parse()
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
	if err := guestprotocol.Serve(ctx, listener); err != nil {
		fmt.Fprintln(os.Stderr, "guest service:", err)
		os.Exit(1)
	}
}
