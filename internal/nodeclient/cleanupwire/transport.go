// Package cleanupwire carries private inspection messages on the node
// side. The workspace helper never receives a TLS key or chooses a URL.
package cleanupwire

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

type Transport struct {
	client *http.Client
	origin string
}

var errInvalid = errors.New("invalid cleanup inspection exchange")

// New binds one node identity and one configured HTTPS origin. Retire
// the transport with the identity. No credentials come from the request.
func New(origin string, config *tls.Config) (*Transport, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || origin != "https://"+u.Host || strings.HasSuffix(u.Host, ":") ||
		config == nil || config.InsecureSkipVerify || config.RootCAs == nil || len(config.Certificates) != 1 ||
		len(config.Certificates[0].Certificate) == 0 || config.Certificates[0].PrivateKey == nil ||
		config.ServerName != "" && config.ServerName != u.Hostname() {
		return nil, errInvalid
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.ParseUint(p, 10, 16); err != nil || n == 0 {
			return nil, errInvalid
		}
	}
	identity := &tls.Config{RootCAs: config.RootCAs.Clone(), Certificates: []tls.Certificate{config.Certificates[0]}, MinVersion: tls.VersionTLS13}
	tr := &http.Transport{TLSClientConfig: identity, DisableCompression: true, MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 10 * time.Second, MaxResponseHeaderBytes: 8192}
	client := &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Transport{client: client, origin: origin}, nil
}

func (t *Transport) CloseIdleConnections() { t.client.CloseIdleConnections() }

// Post sends exactly one bounded message. The helper applies the
// canonical JSON and signature checks before acting on a response.
func (t *Transport) Post(ctx context.Context, path string, raw []byte) (io.ReadCloser, error) {
	limit := 1024
	switch path {
	case "/report":
		limit += checkpoint.MaxDamageDiagnosisBytes
	case "/grant", "/progress":
	default:
		return nil, errInvalid
	}
	if ctx == nil || t == nil || t.client == nil || len(raw) == 0 || len(raw) > limit {
		return nil, errInvalid
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.origin+path, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.GetBody = nil
	resp, err := t.client.Do(req)
	if err != nil {
		return nil, err
	}
	if len(resp.Header.Values("Content-Encoding")) == 0 && !resp.Uncompressed {
		if path == "/report" && resp.StatusCode == http.StatusNoContent {
			return nil, resp.Body.Close()
		}
		if path != "/report" && resp.StatusCode == http.StatusOK && len(resp.Header.Values("Content-Type")) == 1 && resp.Header.Get("Content-Type") == "application/json" {
			// Enforce the bound before forwarding any bytes to the helper,
			// including when the server omits Content-Length.
			maxReply := int64(1024)
			if path == "/grant" {
				maxReply = 4 << 10
			}
			data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
			closeErr := resp.Body.Close()
			if readErr != nil {
				return nil, readErr
			}
			if closeErr != nil {
				return nil, closeErr
			}
			if len(data) == 0 || int64(len(data)) > maxReply {
				return nil, errInvalid
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return io.NopCloser(bytes.NewReader(data)), nil
		}
	}
	resp.Body.Close()
	return nil, errInvalid
}
