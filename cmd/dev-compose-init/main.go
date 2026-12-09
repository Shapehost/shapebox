package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/shapehost/shapebox/internal/devcompose"
	"os"
	"runtime"
	"time"
)

func main() {
	port := flag.Int("https-port", 8443, "localhost HTTPS host port")
	flag.Parse()
	if runtime.GOOS != "linux" || os.Geteuid() != 0 || flag.NArg() != 0 || *port < 1 || *port > 65535 {
		fmt.Fprintln(os.Stderr, "initializer requires Linux root and a valid HTTPS port")
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if devcompose.Initialize(ctx, *port) != nil {
		fmt.Fprintln(os.Stderr, "development initialization failed; fresh empty named volumes required")
		os.Exit(1)
	}
}
