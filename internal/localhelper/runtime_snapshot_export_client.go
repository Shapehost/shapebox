package localhelper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/shapehost/shapebox/internal/snapshotexport"
)

// A separate binary transport preserves the shared helper JSON response bound.
// payload is caller-owned scratch; it is valid only when this function succeeds.
func snapshotExportBinaryRequest(ctx context.Context, socket string, expectedUID uint32, timeout time.Duration, body []byte, headers map[string]string, payload []byte) error {
	if ctx == nil || len(body) > 65536 || len(payload) < 1 || int64(len(payload)) > snapshotexport.ChunkBytes || timeout <= 0 || !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return errors.New("invalid snapshot export transport")
	}
	parent, e := os.Lstat(filepath.Dir(socket))
	if e != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 || parent.Mode().Perm()&0022 != 0 {
		return errors.New("unsafe snapshot export socket parent")
	}
	info, e := os.Lstat(socket)
	if e != nil || info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("unsafe snapshot export socket")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	transport := &http.Transport{Proxy: nil, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10, DisableKeepAlives: true, MaxConnsPerHost: 1, ResponseHeaderTimeout: timeout, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "helper.invalid:80" {
			return nil, errors.New("unexpected snapshot export destination")
		}
		conn, e := (&net.Dialer{}).DialContext(ctx, "unix", socket)
		if e != nil {
			return nil, errors.New("snapshot export connection failed")
		}
		uid, e := clientPeerUID(conn)
		if e != nil || uid != expectedUID {
			conn.Close()
			return nil, errors.New("snapshot export peer rejected")
		}
		return conn, nil
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("snapshot export redirect rejected") }}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, "http://helper.invalid/v1/linux-runtime/snapshot-export/read", bytes.NewReader(body))
	if e != nil {
		return errors.New("invalid snapshot export request")
	}
	req.Header.Set("Content-Type", "application/json")
	response, e := client.Do(req)
	if e != nil {
		return errors.New("snapshot export read unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/octet-stream" || response.ContentLength != int64(len(payload)) || len(response.TransferEncoding) != 0 {
		return errors.New("invalid snapshot export response framing")
	}
	for key, want := range headers {
		values := response.Header.Values(key)
		if len(values) != 1 || values[0] != want {
			return errors.New("snapshot export response identity mismatch")
		}
	}
	checksum := response.Header.Values("X-Agents-Chunk-Sha256")
	if len(checksum) != 1 || len(checksum[0]) != 64 {
		return errors.New("invalid snapshot export response digest")
	}
	if _, e = io.ReadFull(response.Body, payload); e != nil {
		return errors.New("snapshot export response truncated")
	}
	extra, e := io.ReadAll(io.LimitReader(response.Body, 1))
	if e != nil || len(extra) != 0 {
		return errors.New("snapshot export response exceeds bound")
	}
	sum := sha256.Sum256(payload)
	if hex.EncodeToString(sum[:]) != checksum[0] {
		return errors.New("snapshot export response digest mismatch")
	}
	return ctx.Err()
}
