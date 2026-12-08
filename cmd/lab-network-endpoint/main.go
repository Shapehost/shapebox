// lab-network-endpoint is a disposable, single-run network test witness. It is
// not part of the production control plane and never configures host networking.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/shapehost/shapebox/internal/labnetwork"
)

func run() error {
	listen := flag.String("listen", "127.0.0.1:18080", "Explicit TCP listen address; default is loopback")
	dir := flag.String("state-dir", "", "Existing private 0700 journal directory")
	auth := flag.String("credential-file", "", "Private 0600 file containing 64 lowercase hex characters")
	id := flag.String("run-id", "", "One 32-character lowercase hexadecimal test run ID")
	size := flag.Int("payload-bytes", labnetwork.DefaultPayloadBytes, "Deterministic bytes in each direction")
	max := flag.Uint64("max-sequence", labnetwork.MaxSequenceLimit, "Maximum committed sequence; no eviction")
	concurrent := flag.Int("concurrency", 8, "Maximum concurrent handlers (1..16)")
	cert := flag.String("tls-cert", "", "Optional certificate PEM path")
	key := flag.String("tls-key", "", "Optional private 0600 TLS key path")
	flag.Parse()
	if flag.NArg() != 0 {
		return labnetwork.ErrConfiguration
	}
	if (*cert == "") != (*key == "") {
		return labnetwork.ErrConfiguration
	}
	var tlsConfig *tls.Config
	if *cert != "" {
		pair, e := labnetwork.LoadTLSCertificate(*cert, *key)
		if e != nil {
			return e
		}
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, NextProtos: []string{"http/1.1"}}
	}
	endpoint, e := labnetwork.NewServer(labnetwork.Config{StateDirectory: *dir, CredentialFile: *auth, RunID: *id, PayloadBytes: *size, MaxSequence: *max, MaxConcurrency: *concurrent})
	if e != nil {
		return e
	}
	defer endpoint.Close()
	listener, e := net.Listen("tcp", *listen)
	if e != nil {
		return fmt.Errorf("lab network listener unavailable")
	}
	defer listener.Close()
	if e = json.NewEncoder(os.Stdout).Encode(struct {
		Event  string `json:"event"`
		Listen string `json:"listen"`
		RunID  string `json:"run_id"`
		TLS    bool   `json:"tls"`
		Scope  string `json:"scope"`
	}{"listening", listener.Addr().String(), *id, tlsConfig != nil, "isolated_network_test_fixture"}); e != nil {
		return fmt.Errorf("startup notification failed")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return endpoint.Serve(ctx, listener, tlsConfig)
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "lab network endpoint failed; inspect owned configuration and journal")
		os.Exit(1)
	}
}
