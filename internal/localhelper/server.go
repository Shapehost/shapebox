package localhelper

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/installer"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

type credentialListener struct {
	*net.UnixListener
	uid uint32
}

func (l credentialListener) Accept() (net.Conn, error) {
	for {
		c, e := l.AcceptUnix()
		if e != nil {
			return nil, e
		}
		uid, e := peerUID(c)
		if e == nil && uid == l.uid {
			return c, nil
		}
		c.Close()
	}
}

// Serve exposes only read-only observations from a fixed, trusted configuration.
func Serve(ctx context.Context, c Config) error {
	if os.Geteuid() != 0 {
		return errors.New("local helper must run as root")
	}
	if err := validateConfig(c); err != nil {
		return err
	}
	config, err := installer.LoadConfig(c.PreflightConfigFile)
	if err != nil {
		return err
	}
	return serve(ctx, c, func(ctx context.Context) (installer.Snapshot, error) { return installer.Observe(ctx, config) })
}
func serve(ctx context.Context, c Config, observe func(context.Context) (installer.Snapshot, error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := os.Lstat(c.SocketPath); !os.IsNotExist(err) {
		return errors.New("socket path already exists or cannot be inspected")
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: c.SocketPath, Net: "unix"})
	if err != nil {
		return err
	}
	listener.SetUnlinkOnClose(false)
	st, err := os.Lstat(c.SocketPath)
	if err != nil {
		listener.Close()
		return err
	}
	defer func() {
		listener.Close()
		now, e := os.Lstat(c.SocketPath)
		if e == nil && now.Mode()&os.ModeSocket != 0 && os.SameFile(st, now) {
			os.Remove(c.SocketPath)
		}
	}()
	if err = os.Chown(c.SocketPath, 0, int(c.SocketGID)); err != nil {
		return err
	}
	if err = os.Chmod(c.SocketPath, 0660); err != nil {
		return err
	}
	slots := make(chan struct{}, 4)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != "GET" || r.URL.Path != "/v1/probe" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			http.Error(w, "invalid probe request", http.StatusBadRequest)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "helper busy", http.StatusServiceUnavailable)
			return
		}
		probeCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		snapshot, e := observe(probeCtx)
		if e != nil {
			http.Error(w, "probe unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(ProbeResponse{Version: ProtocolVersion, Scope: ProbeScope, Ready: false, Snapshot: snapshot})
	})
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 35 * time.Second, IdleTimeout: 2 * time.Second, MaxHeaderBytes: 4096, BaseContext: func(net.Listener) context.Context { return ctx }}
	// Closing connections on cancellation also cancels every observation context.
	var wg sync.WaitGroup
	wg.Add(1)
	done := make(chan struct{})
	go func() {
		defer wg.Done()
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if server.Shutdown(shutdownCtx) != nil {
				server.Close()
			}
		case <-done:
		}
	}()
	err = server.Serve(credentialListener{listener, *c.AllowedUID})
	close(done)
	wg.Wait()
	if errors.Is(err, http.ErrServerClosed) || ctx.Err() != nil {
		return nil
	}
	return err
}
