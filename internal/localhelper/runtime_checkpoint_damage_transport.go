package localhelper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

const damagePath = checkpointPrefix + "damage-recovery"
const damageProtocol = "shapebox-damage-v1"
const damageDigest = "X-Recovery-Command-SHA256"
const damageTimeout = 15 * time.Minute

// The manager must invoke the callbacks synchronously, under its own
// verified owner lock. Only the helper observes generation and selects keys.
type damageRecoveryManager interface {
	RecoverDamage(context.Context, hostruntime.CheckpointDamageRecoveryCommand,
		func() (string, string, string),
		func(context.Context, string, string) (executiongrant.Grant, error),
		func(context.Context, string, string) (executiongrant.Grant, error)) (hostruntime.CheckpointDamageRecoveryResult, error)
}

func damageHeaders(h http.Header, hash string) bool {
	return len(h.Values("Connection")) == 1 && strings.EqualFold(h.Get("Connection"), "upgrade") &&
		len(h.Values("Upgrade")) == 1 && h.Get("Upgrade") == damageProtocol &&
		len(h.Values(damageDigest)) == 1 && h.Get(damageDigest) == hash
}

func (h *runtimeHandler) serveDamageRecovery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	defer r.Body.Close()
	var cmd hostruntime.CheckpointDamageRecoveryCommand
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, hostruntime.CheckpointPrelaunchMaxBytes))
	if r.Method != "POST" || r.URL.RequestURI() != damagePath || r.ProtoMajor != 1 || r.ProtoMinor != 1 ||
		r.Header.Get("Content-Type") != "application/json" || err != nil || r.ContentLength != int64(len(raw)) || json.Unmarshal(raw, &cmd) != nil {
		http.Error(w, "invalid recovery request", 400)
		return
	}
	canonical, err := json.Marshal(cmd)
	hash := cmd.SHA256()
	if err != nil || !bytes.Equal(raw, canonical) {
		http.Error(w, "invalid recovery request", 400)
		return
	}
	if hash == "" || !damageHeaders(r.Header, hash) {
		http.Error(w, "invalid recovery upgrade", 400)
		return
	}
	if h.historicalGeneration != "" || h.trust.NodeID != cmd.Candidate.Fence.Command.Resume().Manifest.Source.NodeID || validRuntimeTrustKeys(h.trust) != nil {
		http.Error(w, "invalid recovery owner", 403)
		return
	}
	manager, ok := h.manager.(damageRecoveryManager)
	hijacker, can := w.(http.Hijacker)
	if !ok || !can || h.generation == nil || r.Context().Err() != nil {
		http.Error(w, "recovery unavailable", 409)
		return
	}
	conn, rw, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	if rw.Reader.Buffered() != 0 || conn.SetDeadline(time.Now().Add(5*time.Second)) != nil {
		return
	}
	if _, err = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + damageProtocol + "\r\n" + damageDigest + ": " + hash + "\r\n\r\n"); err != nil || rw.Flush() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), damageTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return
	}
	if h.transitionContext != nil {
		ctx = h.transitionContext(ctx)
	}
	x := damageExchange{conn: conn, reader: rw.Reader, cmd: cmd}
	result, err := h.runDamageExchange(ctx, manager, &x)
	if err != nil || ctx.Err() != nil || cmd.SHA256() != hash {
		return
	}
	frame := damageFrame{Version: 1, Phase: "result", Operation: cmd.Candidate.Identity.OperationID, Digest: hash, Result: &result}
	if x.accept(frame) {
		_ = frame.write(conn)
	}
}

func (h *runtimeHandler) runDamageExchange(ctx context.Context, m damageRecoveryManager, x *damageExchange) (hostruntime.CheckpointDamageRecoveryResult, error) {
	cmd := x.cmd
	manifest := cmd.Candidate.Fence.Command.Resume().Manifest
	s := manifest.Source
	var key, generation string
	trust := func() (string, string, string) { return key, h.trust.NodeID, generation }
	request := func(phase string) func(context.Context, string, string) (executiongrant.Grant, error) {
		return func(call context.Context, op, digest string) (executiongrant.Grant, error) {
			key, generation = "", ""
			var zero executiongrant.Grant
			if call.Err() != nil || op != cmd.Candidate.Identity.OperationID || digest != cmd.SHA256() {
				return zero, executiongrant.ErrInvalid
			}
			o, err := h.generation(call)
			a := o.Generation.Artifacts
			if err != nil || !o.Valid() || o.SHA256 != cmd.Candidate.Identity.NodeGenerationSHA256 || o.Generation.BootID != manifest.Compatibility.HostBootID ||
				o.Generation.EffectiveRuntimeProfile() != manifest.Resources || a == nil || a.Firecracker != s.FirecrackerSHA256 || a.Jailer != s.JailerSHA256 || a.RootFS != s.RootFSSHA256 || a.Kernel != s.KernelSHA256 || a.DataDisk != s.DataDiskSHA256 || a.Initrd != s.InitrdSHA256 {
				return zero, hostruntime.ErrProfileConflict
			}
			g, err := x.challenge(call, phase, op, digest, func(g executiongrant.Grant) error {
				return cmd.VerifyGrant(h.trust.verifierFor(g), h.trust.NodeID, o.SHA256, g, time.Now().UTC())
			})
			if err != nil {
				return zero, err
			}
			key, generation = h.trust.verifierFor(g), o.SHA256
			return g, nil
		}
	}
	return m.RecoverDamage(ctx, cmd, trust, request("prepare"), request("boot"))
}

// RuntimeDamageRecovery never redirects or retries a lost reply.
func RuntimeDamageRecovery(ctx context.Context, socket, node string, cmd hostruntime.CheckpointDamageRecoveryCommand, sign func(context.Context, string, string, string) (executiongrant.Grant, error)) (hostruntime.CheckpointDamageRecoveryResult, error) {
	var zero hostruntime.CheckpointDamageRecoveryResult
	if sign == nil || !cmd.Valid() || node != cmd.Candidate.Fence.Command.Resume().Manifest.Source.NodeID || !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return zero, hostruntime.ErrInvalid
	}
	parent, err := os.Lstat(filepath.Dir(socket))
	if err != nil || !parent.IsDir() || parent.Mode().Perm()&0022 != 0 {
		return zero, hostruntime.ErrInvalid
	}
	info, err := os.Lstat(socket)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return zero, hostruntime.ErrInvalid
	}
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", socket)
	if err != nil {
		return zero, err
	}
	defer conn.Close()
	uid, err := clientPeerUID(conn)
	if err != nil || uid != 0 {
		return zero, errHelperTransportLost
	}
	return damageUpgrade(ctx, conn, cmd, sign)
}

func damageUpgrade(ctx context.Context, conn net.Conn, cmd hostruntime.CheckpointDamageRecoveryCommand, sign damageSigner) (hostruntime.CheckpointDamageRecoveryResult, error) {
	var zero hostruntime.CheckpointDamageRecoveryResult
	ctx, cancel := context.WithTimeout(ctx, damageTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	raw, err := json.Marshal(cmd)
	hash := cmd.SHA256()
	if err != nil || len(raw) > hostruntime.CheckpointPrelaunchMaxBytes || hash == "" || ctx.Err() != nil {
		return zero, hostruntime.ErrInvalid
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://helper.invalid"+damagePath, bytes.NewReader(raw))
	if err != nil {
		return zero, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", damageProtocol)
	req.Header.Set(damageDigest, hash)
	if conn.SetDeadline(time.Now().Add(5*time.Second)) != nil || req.Write(conn) != nil {
		return zero, errHelperTransportLost
	}
	limited := &fileStreamHeaderReader{Reader: conn, remaining: 16 << 10}
	reader := bufio.NewReader(limited)
	response, err := http.ReadResponse(reader, req)
	if err != nil || response.StatusCode != 101 || !damageHeaders(response.Header, hash) || len(response.TransferEncoding) != 0 || response.Header.Get("Content-Length") != "" {
		return zero, errHelperTransportLost
	}
	limited.unlimited = true
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return zero, errHelperTransportLost
	}
	x := damageExchange{conn: conn, reader: reader, cmd: cmd}
	return x.respond(ctx, sign)
}
