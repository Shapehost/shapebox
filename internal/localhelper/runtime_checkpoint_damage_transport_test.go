package localhelper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

type recoveryTransportFake struct {
	runtimeFake
	r    hostruntime.CheckpointDamageRecoveryResult
	kind string
}

func (m *recoveryTransportFake) RecoverDamage(ctx context.Context, cmd hostruntime.CheckpointDamageRecoveryCommand,
	trust func() (string, string, string), prepare, boot func(context.Context, string, string) (executiongrant.Grant, error)) (hostruntime.CheckpointDamageRecoveryResult, error) {
	var zero hostruntime.CheckpointDamageRecoveryResult
	if m.kind == "held" {
		return m.r, nil
	}
	for _, request := range []func(context.Context, string, string) (executiongrant.Grant, error){prepare, boot} {
		g, err := request(ctx, cmd.Candidate.Identity.OperationID, cmd.SHA256())
		if err != nil {
			return zero, err
		}
		key, node, generation := trust()
		if cmd.VerifyGrant(key, node, generation, g, time.Now()) != nil {
			return zero, executiongrant.ErrInvalid
		}
	}
	if m.kind == "lost" {
		return zero, hostruntime.ErrRecoveryRequired
	}
	r := m.r
	if m.kind == "changed" {
		r.ProcessStateLost = false
	}
	return r, nil
}

func damageTransportFixture(t *testing.T, kind string) (*runtimeHandler, hostruntime.CheckpointDamageRecoveryResult, damageSigner, *atomic.Int32) {
	t.Helper()
	signer := sec15Signer(t)
	r := helperDamageStopRequest(t, signer).Startup
	prev := r.Command.Candidate.Fence.Command.Resume()
	o := runtimeObservation()
	o.Generation.BootID = prev.Manifest.Compatibility.HostBootID
	src := prev.Manifest.Source
	a := o.Generation.Artifacts
	a.Firecracker, a.Jailer, a.Kernel, a.RootFS, a.DataDisk, a.Initrd = src.FirecrackerSHA256, src.JailerSHA256, src.KernelSHA256, src.RootFSSHA256, src.DataDiskSHA256, src.InitrdSHA256
	if kind == "artifact" {
		a.Kernel = strings.Repeat("a", 64)
	}
	if kind == "bootid" {
		o.Generation.BootID = src.GuestBootID
	}
	raw, _ := json.Marshal(o.Generation)
	sum := sha256.Sum256(raw)
	o.SHA256 = hex.EncodeToString(sum[:])
	s, _, _ := helperRecoveryCommands()
	s.Source.NodeGenerationSHA256 = o.SHA256
	prev.Manifest.Source = s.ManifestSource()
	prev.ManifestSHA256 = prev.Manifest.SHA256()
	prev.Identity.NodeGenerationSHA256 = o.SHA256
	_, f := transitiontest.DamageFence(prev, strings.Repeat("6", 32), strings.Repeat("f1", 16))
	c := &r.Command.Candidate
	c.Fence, c.FenceSHA256, c.Identity.NodeGenerationSHA256 = f, f.SHA256(), o.SHA256
	r.Status.CommandSHA256 = r.Command.SHA256()
	r.Runtime.CommandSHA256 = r.Status.CommandSHA256
	if !o.Valid() || !r.ValidFor(r.Command) {
		t.Fatal("invalid transport fixture", o.Valid(), r.Command.Valid())
	}
	m := &recoveryTransportFake{r: r, kind: kind}
	var observations, calls atomic.Int32
	h := &runtimeHandler{manager: m, trust: RuntimeTrust{NodeID: src.NodeID, PublicKey: signer.PublicKey()}, generation: func(context.Context) (hostruntime.GenerationObservation, error) {
		if observations.Add(1) > 1 && kind == "drift" {
			return runtimeObservation(), nil
		}
		return o, nil
	}}
	switch kind {
	case "foreign":
		h.trust.NodeID = "other"
	case "historical":
		h.historicalGeneration = o.SHA256
	case "retired":
		h.trust.RetiredPublicKeys = []string{signer.PublicKey()}
		h.trust.PublicKey = sec15Signer(t).PublicKey()
	case "unknown":
		h.trust.PublicKey = sec15Signer(t).PublicKey()
	case "unsupported":
		h.manager = &runtimeFake{}
	}
	sign := func(_ context.Context, op, digest, challenge string) (executiongrant.Grant, error) {
		calls.Add(1)
		now := time.Now().UTC()
		if kind == "expired" {
			now = now.Add(-time.Minute)
		}
		return signer.SignDamageRecovery(digest, src.NodeID, o.SHA256, op, challenge, now, now.Add(20*time.Second))
	}
	return h, r, sign, &calls
}

func TestDamageRecoveryUpgrade(t *testing.T) {
	for _, kind := range []string{"valid", "held", "foreign", "historical", "unsupported", "retired", "unknown", "expired", "drift", "artifact", "bootid", "lost", "changed", "digest", "duplicate", "oversize", "buffered", "wrong_reply"} {
		t.Run(kind, func(t *testing.T) {
			h, r, sign, calls := damageTransportFixture(t, kind)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				switch kind {
				case "digest":
					q.Header.Set(damageDigest, strings.Repeat("0", 64))
				case "duplicate", "oversize", "buffered", "wrong_reply":
					if _, err := io.Copy(io.Discard, q.Body); err != nil {
						return
					}
					conn, rw, err := w.(http.Hijacker).Hijack()
					if err != nil {
						return
					}
					defer conn.Close()
					conn.SetDeadline(time.Now().Add(time.Second))
					hash := r.Command.SHA256()
					extra := ""
					switch kind {
					case "duplicate":
						extra = damageDigest + ": other\r\n"
					case "oversize":
						extra = "X-Long: " + strings.Repeat("a", 20<<10) + "\r\n"
					case "wrong_reply":
						hash = strings.Repeat("0", 64)
					}
					var buf bytes.Buffer
					buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + damageProtocol + "\r\n" + damageDigest + ": " + hash + "\r\n" + extra + "\r\n")
					challenge := damageFrame{Version: 1, Phase: "boot", Challenge: "boot:" + strings.Repeat("c", 32), Operation: r.Status.OperationID, Digest: r.Command.SHA256()}
					if challenge.write(&buf) != nil {
						return
					}
					if _, err = conn.Write(buf.Bytes()); err != nil {
						return
					}
					reply, err := readDamageFrame(rw.Reader, 4096)
					if err == nil && reply.Grant != nil {
						challenge.Phase = "result"
						challenge.Challenge = ""
						challenge.Result = &r
						challenge.write(conn)
					}
					return
				}
				h.ServeHTTP(w, q)
			}))
			defer server.Close()
			conn, err := net.Dial("tcp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			got, err := damageUpgrade(ctx, conn, r.Command, sign)
			want := kind == "valid" || kind == "held" || kind == "retired" || kind == "buffered"
			counts := map[string]int32{"buffered": 1, "valid": 2, "retired": 2, "drift": 1, "unknown": 1, "expired": 1, "lost": 2, "changed": 2}
			if (err == nil) != want || calls.Load() != counts[kind] || (want && got.SHA256() != r.SHA256()) || (!want && got.Version != 0) {
				t.Fatal(kind, err, calls.Load())
			}
		})
	}
}
