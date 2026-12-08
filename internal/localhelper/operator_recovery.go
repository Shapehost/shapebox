package localhelper

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

type operatorRecoveryRuntime interface {
	RecoverStopped(context.Context, hostruntime.RecoveryRequest) (hostruntime.RecoveryReceipt, error)
}

// OperatorRecoveryStartIntentDiscarded is the 409 body when recovery
// discarded a zero-length start intent (N3, LNX-19) instead of retiring the
// operation. Clients print it; it is not a receipt.
const OperatorRecoveryStartIntentDiscarded = "zero-length start intent discarded (LNX-19); no receipt: the control plane retry recreates the create"

// OperatorRecoverySocket is separate from the unprivileged agent's socket.
func OperatorRecoverySocket(c Config) string {
	return filepath.Join(filepath.Dir(c.SocketPath), "recovery.sock")
}

func startOperatorRecovery(ctx context.Context, c Config, manager operatorRecoveryRuntime, admit func() (func(), bool)) (func(), error) {
	path := OperatorRecoverySocket(c)
	if path == c.SocketPath || len(path) > 100 {
		return nil, errors.New("invalid operator recovery socket path")
	}
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		return nil, errors.New("operator socket already exists or cannot be inspected")
	}
	listener, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		return nil, e
	}
	listener.SetUnlinkOnClose(false)
	identity, e := os.Lstat(path)
	if e != nil {
		listener.Close()
		return nil, e
	}
	remove := func() {
		listener.Close()
		if current, e := os.Lstat(path); e == nil && current.Mode()&os.ModeSocket != 0 && os.SameFile(identity, current) {
			os.Remove(path)
		}
	}
	if e = os.Chown(path, 0, 0); e != nil {
		remove()
		return nil, e
	}
	if e = os.Chmod(path, 0600); e != nil {
		remove()
		return nil, e
	}
	gate := make(chan struct{}, 1)
	server := &http.Server{ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 35 * time.Second, IdleTimeout: 2 * time.Second, MaxHeaderBytes: 4096, BaseContext: func(net.Listener) context.Context { return ctx }}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		done, ok := admit()
		if !ok {
			http.Error(w, "helper shutting down", 503)
			return
		}
		defer done()
		w.Header().Set("Cache-Control", "no-store")
		select {
		case gate <- struct{}{}:
			defer func() { <-gate }()
		default:
			http.Error(w, "recovery busy", 503)
			return
		}
		if r.URL.Path == OperatorFileStreamRepairPath {
			repair, _ := manager.(operatorFileStreamRepairRuntime)
			serveOperatorFileStreamRepair(w, r, repair)
			return
		}
		serveOperatorRecovery(w, r, manager)
	})
	go func() { _ = server.Serve(credentialListener{listener, 0}) }()
	return func() { server.Close(); remove() }, nil
}

func serveOperatorRecovery(w http.ResponseWriter, r *http.Request, manager operatorRecoveryRuntime) {
	media, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if manager == nil || r.Method != "POST" || r.URL.Path != "/v1/operator/runtime-recover" || r.URL.RawQuery != "" || r.URL.ForceQuery || e != nil || media != "application/json" {
		http.Error(w, "invalid recovery request", 400)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var input hostruntime.RecoveryRequest
	if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF || !input.Valid() {
		http.Error(w, "invalid recovery request", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	receipt, e := manager.RecoverStopped(ctx, input)
	if errors.Is(e, hostruntime.ErrStartIntentDiscarded) {
		// N3, LNX-19: no terminal and no receipt. The operation is
		// back to its route alone, and the control plane's retry recreates
		// the create. Same status as a refusal: nothing was retired.
		log.Printf("explicit runtime recovery discarded a zero-length start intent: %v", e)
		http.Error(w, OperatorRecoveryStartIntentDiscarded, 409)
		return
	}
	if e != nil {
		log.Printf("explicit runtime recovery refused: %v", e)
		http.Error(w, "runtime recovery refused; inspect retained ownership journals", 409)
		return
	}
	if !receipt.Valid() || receipt.RecoveryRequest != input {
		http.Error(w, "invalid recovery result", 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(receipt)
}
