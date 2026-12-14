package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/shapehost/shapebox/internal/devcompose"
)

func main() {
	port := flag.Int("https-port", 8443, "localhost HTTPS host port")
	renew := flag.Bool("renew-tls", false, "renew only the development localhost certificate")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if *renew {
		if runtime.GOOS != "linux" || flag.NArg() != 0 || flag.NFlag() != 1 || devcompose.RenewTLS(ctx) != nil {
			fmt.Fprintln(os.Stderr, "development TLS renewal failed")
			os.Exit(1)
		}
		fmt.Println("Development certificate renewed. Refresh local trust and restart the control plane.")
		return
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 || flag.NArg() != 0 || *port < 1 || *port > 65535 {
		fmt.Fprintln(os.Stderr, "initializer requires Linux root and a valid HTTPS port")
		os.Exit(1)
	}
	if devcompose.Initialize(ctx, *port) != nil {
		fmt.Fprintln(os.Stderr, "development initialization failed; fresh empty named volumes required")
		os.Exit(1)
	}
}
