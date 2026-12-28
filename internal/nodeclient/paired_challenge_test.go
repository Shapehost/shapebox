package nodeclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

func TestPairedChallenge(t *testing.T) {
	for _, name := range []string{
		"exact", "short", "long", "chunked long", "redirect", "forbidden", "retryable", "wrong type", "duplicate type", "encoding",
		"empty", "over limit", "unbounded", "late", "canceled", "closed", "pending", "unenrolled", "marked", "no client auth",
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			raw := bytes.Repeat([]byte{0xdb}, teardownproof.MaxPairedChallengeBytes)
			signature := bytes.Repeat([]byte{0xe7}, ed25519.SignatureSize)
			const media = "application/octet-stream"
			open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				body, err := io.ReadAll(io.LimitReader(r.Body, teardownproof.MaxPairedChallengeBytes+1))
				if err != nil || r.Method != http.MethodPost || r.RequestURI != "/v1/nodes/teardown-paired-challenge" ||
					r.Proto != "HTTP/1.1" || !r.Close || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 ||
					r.Header.Get("Content-Type") != media || r.Header.Get("Accept") != media || r.Header.Get("Accept-Encoding") != "" ||
					r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" || r.ContentLength != int64(len(raw)) || !bytes.Equal(body, raw) {
					t.Error("unexpected challenge request")
				}
				w.Header().Set("Content-Type", media)
				switch name {
				case "short":
					w.Write(signature[1:])
					return
				case "chunked long", "long":
					if name == "chunked long" {
						w.(http.Flusher).Flush()
					}
					w.Write(append(signature, 0))
					return
				case "redirect":
					http.Redirect(w, r, "/other", http.StatusFound)
					return
				case "forbidden":
					w.WriteHeader(http.StatusForbidden)
					io.WriteString(w, `{"error":"node_revoked","node_id":"`+commandTestNode+`"}`)
					return
				case "retryable":
					w.WriteHeader(http.StatusServiceUnavailable)
				case "wrong type":
					w.Header().Set("Content-Type", "application/json")
				case "duplicate type":
					w.Header().Add("Content-Type", media)
				case "encoding":
					w.Header().Set("Content-Encoding", "gzip")
				}
				w.Write(signature)
			}))
			client := open()
			cfg := client.cfg
			client.Close()
			read := func() []byte {
				t.Helper()
				data, err := os.ReadFile(filepath.Join(dir, "identity.json"))
				if err != nil {
					t.Fatal(err)
				}
				return data
			}
			before := read()
			defer clear(before)
			if name == "marked" {
				if err := os.WriteFile(filepath.Join(dir, revocationFile), []byte(`{"version":1,"node_id":"`+commandTestNode+`"}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			c, err := OpenHistoricalRecovery(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			want := int32(0)
			switch name {
			case "empty":
				raw = nil
			case "over limit":
				raw = append(raw, 0)
			case "unbounded":
				ctx = context.Background()
			case "late":
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(t.Context(), 6*time.Minute)
				defer stop()
			case "canceled":
				cancel()
			case "closed":
				c.Close()
			case "pending":
				c.state.Pending = &pendingRotation{}
			case "unenrolled":
				c.state.NodeID, c.state.CertificatePEM = "", nil
			case "marked":
			case "no client auth":
				s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					w.Header().Set("Content-Type", media)
					w.Write(signature)
				}))
				defer s.Close()
				c.cfg.ServerURL, c.state.ServerURL = s.URL, s.URL
			default:
				want = 1
			}
			got, err := c.PairedChallenge(ctx, raw)
			if name == "exact" {
				if err != nil || !bytes.Equal(got, signature) {
					t.Fatal("expected one signature", err)
				}
			} else if err == nil || got != nil {
				t.Fatal("accepted uncertain exchange")
			}
			after := read()
			defer clear(after)
			if calls.Load() != want || c.Revoked() || !bytes.Equal(before, after) {
				t.Fatal("unexpected request count or identity change", calls.Load())
			}
			if _, err := os.Lstat(filepath.Join(dir, revocationFile)); name != "marked" && !os.IsNotExist(err) {
				t.Fatal("wrote revocation marker")
			}
		})
	}
}

func TestPairedChallengeStateContinuity(t *testing.T) {
	for _, fault := range []string{"busy", "new_identity", "late_identity", "late_copy", "new_root", "new_lock", "late_root", "late_lock", "late_marker"} {
		t.Run(fault, func(t *testing.T) {
			var calls atomic.Int32
			var dir string
			disturb := func() {
				switch fault {
				case "new_root", "late_root":
					if err := os.Rename(dir, dir+".old"); err != nil {
						t.Error(err)
						return
					}
					if err := os.Mkdir(dir, 0700); err != nil {
						t.Error(err)
						return
					}
					if err := os.Rename(filepath.Join(dir+".old", "lock"), filepath.Join(dir, "lock")); err != nil {
						t.Error(err)
					}
				case "new_lock", "late_lock":
					lock := filepath.Join(dir, "lock")
					if err := os.Rename(lock, lock+".old"); err != nil {
						t.Error(err)
						return
					}
					if err := os.WriteFile(lock, nil, 0600); err != nil {
						t.Error(err)
					}
				case "new_identity", "late_identity", "late_copy":
					path := filepath.Join(dir, "identity.json")
					data, err := os.ReadFile(path)
					if err != nil {
						t.Error(err)
						return
					}
					defer clear(data)
					if fault == "late_copy" {
						if err := os.Rename(path, path+".old"); err != nil {
							t.Error(err)
							return
						}
					} else {
						data[0] ^= 1
					}
					if err := os.WriteFile(path, data, 0600); err != nil {
						t.Error(err)
					}
				case "late_marker":
					if err := os.WriteFile(filepath.Join(dir, revocationFile), []byte("uncertain"), 0600); err != nil {
						t.Error(err)
					}
				}
			}
			ready := make(chan struct{})
			open, dir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				<-ready
				calls.Add(1)
				disturb()
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Write(make([]byte, ed25519.SignatureSize))
			}))
			close(ready)
			c := open()
			defer c.Close()
			var want int32
			switch fault {
			case "busy":
				c.identityMu.Lock()
				defer c.identityMu.Unlock()
			case "new_lock", "new_root", "new_identity":
				disturb()
			default:
				want = 1
			}
			ctx, stop := context.WithTimeout(t.Context(), time.Minute)
			defer stop()
			got, err := c.PairedChallenge(ctx, []byte("challenge"))
			if err == nil || got != nil || calls.Load() != want {
				t.Fatal("state substitution admitted", err, calls.Load())
			}
		})
	}
}
