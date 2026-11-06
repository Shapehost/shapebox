package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const clientTimeout = 35 * time.Second
const responseLimit = 65536

// Probe authenticates a root-owned helper using kernel peer credentials before
// sending HTTP. There is no TCP, proxy, redirect or alternate endpoint fallback.
func Probe(ctx context.Context, socketPath string) (ProbeResponse, error) {
	return probeWithUID(ctx, socketPath, 0)
}
func probeWithUID(ctx context.Context, socketPath string, expectedUID uint32) (ProbeResponse, error) {
	var result ProbeResponse
	if !filepath.IsAbs(socketPath) || filepath.Clean(socketPath) != socketPath {
		return result, errors.New("absolute clean helper socket path required")
	}
	parent, err := os.Lstat(filepath.Dir(socketPath))
	if err != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 || parent.Mode().Perm()&0022 != 0 {
		return result, errors.New("helper socket parent must be a protected directory")
	}
	info, err := os.Lstat(socketPath)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 {
		return result, errors.New("helper path must be a Unix socket")
	}
	ctx, cancel := context.WithTimeout(ctx, clientTimeout)
	defer cancel()
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, MaxConnsPerHost: 1, ResponseHeaderTimeout: clientTimeout,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			// The HTTP authority is a sentinel and is never resolved.
			if network != "tcp" || address != "helper.invalid:80" {
				return nil, errors.New("unexpected helper transport destination")
			}
			conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
			if err != nil {
				return nil, errors.New("helper connection failed")
			}
			uid, err := clientPeerUID(conn)
			if err != nil || uid != expectedUID {
				conn.Close()
				return nil, errors.New("helper peer identity rejected")
			}
			return conn, nil
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: clientTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("helper redirect rejected") }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://helper.invalid/v1/probe", nil)
	if err != nil {
		return result, err
	}
	response, err := client.Do(request)
	if err != nil {
		return result, errors.New("helper probe failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return result, errors.New("helper probe rejected")
	}
	b, err := io.ReadAll(io.LimitReader(response.Body, responseLimit+1))
	if err != nil || len(b) > responseLimit {
		return result, errors.New("helper response exceeds bound or was interrupted")
	}
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&result); err != nil {
		return ProbeResponse{}, errors.New("invalid helper response")
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return ProbeResponse{}, errors.New("trailing helper response")
	}
	if result.Version != ProtocolVersion || result.Scope != ProbeScope || result.Ready {
		return ProbeResponse{}, errors.New("unsupported helper protocol or scope")
	}
	switch result.Snapshot.Status {
	case "PreflightPassed", "Blocked", "NeedsReboot":
	default:
		return ProbeResponse{}, errors.New("invalid helper snapshot status")
	}
	return result, nil
}
