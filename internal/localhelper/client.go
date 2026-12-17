package localhelper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/telemetry"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

var errHelperTransportLost = errors.New("helper probe failed")

const clientTimeout = 35 * time.Second
const responseLimit = 65536

// Probe authenticates a root-owned helper using kernel peer credentials before
// sending HTTP. There is no TCP, proxy, redirect or alternate endpoint fallback.
func Probe(ctx context.Context, socketPath string) (ProbeResponse, error) {
	return probeWithUID(ctx, socketPath, 0)
}

type clientPeer struct {
	uid uint32
	pid int // zero for existing callers that require only the UID
}

func clientPeerUID(conn net.Conn) (uint32, error) {
	peer, err := clientIdentity(conn)
	return peer.uid, err
}

func probeWithUID(ctx context.Context, socketPath string, expectedUID uint32) (ProbeResponse, error) {
	return probeForPeer(ctx, socketPath, clientPeer{uid: expectedUID})
}

func probeForPeer(ctx context.Context, socketPath string, expected clientPeer) (ProbeResponse, error) {
	var result ProbeResponse
	if err := helperRequestForPeer(ctx, socketPath, expected, clientTimeout, http.MethodGet, "/v1/probe", nil, &result); err != nil {
		return result, err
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

func helperRequest(ctx context.Context, socketPath string, expectedUID uint32, timeout time.Duration, method, path string, body io.Reader, result any) error {
	return helperRequestForPeer(ctx, socketPath, clientPeer{uid: expectedUID}, timeout, method, path, body, result)
}

func helperRequestForPeer(ctx context.Context, socketPath string, expected clientPeer, timeout time.Duration, method, path string, body io.Reader, result any) error {
	if !filepath.IsAbs(socketPath) || filepath.Clean(socketPath) != socketPath {
		return errors.New("absolute clean helper socket path required")
	}
	parent, err := os.Lstat(filepath.Dir(socketPath))
	if err != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 || parent.Mode().Perm()&0022 != 0 {
		return errors.New("helper socket parent must be a protected directory")
	}
	info, err := os.Lstat(socketPath)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("helper path must be a Unix socket")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	transport := &http.Transport{
		Proxy: nil, DisableKeepAlives: true, MaxConnsPerHost: 1, ResponseHeaderTimeout: timeout,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			// The HTTP authority is a sentinel and is never resolved.
			if network != "tcp" || address != "helper.invalid:80" {
				return nil, errors.New("unexpected helper transport destination")
			}
			conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
			if err != nil {
				return nil, errors.New("helper connection failed")
			}
			peer, err := clientIdentity(conn)
			if err != nil || peer.uid != expected.uid || (expected.pid != 0 && peer.pid != expected.pid) {
				conn.Close()
				return nil, errors.New("helper peer identity rejected")
			}
			return conn, nil
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("helper redirect rejected") }}
	request, err := http.NewRequestWithContext(ctx, method, "http://helper.invalid"+path, body)
	if err != nil {
		return err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	telemetry.SetHeader(ctx, request.Header)
	response, err := client.Do(request)
	if err != nil {
		// Do not classify trust, redirect or protocol refusals as lost
		// replies. Only a transport interruption permits deferral.
		if helperTransportInterrupted(err) {
			return errHelperTransportLost
		}
		return errors.New("helper probe failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return newHelperRejectionFor(response, path)
	}
	limit := responseLimit
	// Cleanup binds up to 1024 checkpoint pins; other responses retain the original bound.
	if path == checkpointPrefix+"cleanup" || path == checkpointPrefix+"cleanup-lookup" {
		limit = 262144
	}
	// Transition receipts retain full immutable source and recovery history.
	switch path {
	case checkpointPrefix + "transition-resume", checkpointPrefix + "transition-resume-prepare", checkpointPrefix + "transition-resume-lookup", checkpointPrefix + "transition-ownership-observation", checkpointPrefix + "transition-ambiguous", checkpointPrefix + "transition-ambiguous-prepare", checkpointPrefix + "transition-ambiguous-lookup", checkpointPrefix + "transition-terminal", checkpointPrefix + "transition-terminal-lookup", checkpointPrefix + "transition-terminal-prepare", checkpointPrefix + "transition-disposal", checkpointPrefix + "transition-disposal-lookup", checkpointPrefix + "transition-disposal-prepare", checkpointPrefix + "transition-ambiguous-disposal", checkpointPrefix + "transition-ambiguous-disposal-lookup", checkpointPrefix + "transition-ambiguous-disposal-prepare", checkpointPrefix + "transition-predecessor-disposal", checkpointPrefix + "transition-predecessor-disposal-lookup", checkpointPrefix + "transition-predecessor-disposal-prepare":
		limit = 128 << 10
	}
	if path == checkpointPrefix+"transition-cleanup" || path == checkpointPrefix+"transition-cleanup-lookup" {
		limit = 512 << 10
	}
	if path == checkpointPrefix+"transition-collect" || path == checkpointPrefix+"transition-collect-lookup" {
		limit = 512 << 10
	}
	// A reboot-collection receipt lists every removed resource and is returned
	// only after the storage is deleted; refusing a valid one would strand the
	// receipt and its holds (CKP-13). Its bound derives from the receipt
	// contract; keep it to this exact route.
	if path == rebootCollectionPath {
		limit = hostruntime.MaxRebootCollectionResultBytes
	}
	// Source cleanup carries a bounded full lineage plus its typed receipt.
	// Keep the larger envelope restricted to these exact routes.
	switch path {
	case checkpointPrefix + "ordinary-resume-cleanup", checkpointPrefix + "ordinary-resume-cleanup-prepare", checkpointPrefix + "ordinary-resume-cleanup-lookup", checkpointPrefix + "ordinary-resume-cleanup-progress":
		limit = 1 << 20
	}
	b, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if len(b) <= limit && response.ContentLength <= int64(limit) && helperTransportInterrupted(err) {
		return errHelperTransportLost
	}
	if err != nil || len(b) > limit {
		return errors.New("helper response exceeds bound or was interrupted")
	}
	return decodeHelperResponse(b, result)
}

func helperTransportInterrupted(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

// decodeHelperResponse is the node's one strict decoder for every helper
// reply: unknown fields and trailing data are refused.
func decodeHelperResponse(b []byte, result any) error {
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(result); err != nil {
		return errors.New("invalid helper response")
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing helper response")
	}
	return nil
}
