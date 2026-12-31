//go:build linux || darwin

package userclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/runtimeartifacts"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestReviewedUpgradeAuthorization(t *testing.T) {
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	encoded := func(value any) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		check(err)
		return raw
	}
	digest := func(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
	key, err := executiongrant.GenerateKey()
	check(err)
	signer, err := executiongrant.NewSigner(key)
	check(err)
	request := "reviewed-attempt"
	node, actor := strings.Repeat("a", 32), strings.Repeat("b", 32)
	hash := strings.Repeat("e", 64)
	input := machines.UpgradeAuthorizationInput{NodeID: node, InstallSHA256: digest([]byte("install")), GenerationSHA256: digest([]byte("source")),
		ManifestSHA256: digest([]byte("manifest")), PolicyID: strings.Repeat("d", 32), ValiditySeconds: 120}
	want := encoded(machines.UpgradeAuthorizationRequest{Key: request, Class: "ii", UpgradeAuthorizationInput: input})
	art := runtimeartifacts.RuntimeArtifacts{Architecture: "amd64", Helper: hash, Firecracker: hash, Jailer: hash, Kernel: hash, RootFS: hash, DataDisk: hash}
	now := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Second)
	payload := upgradegrant.Payload{Version: 1, ID: strings.Repeat("c", 32), KeyID: signer.KeyID(), Class: "ii", NodeID: node, GenerationSHA256: input.GenerationSHA256,
		ManifestSHA256: input.ManifestSHA256, PolicyID: input.PolicyID, Artifacts: art, MaintenanceMode: "cordoned", UpgradeAllowed: true,
		StoppedMachines: 1, CPSchemaVersion: 118, CPRelease: "v0.2.0", PreviousRelease: "v0.1.0", IssuedAt: now, ExpiresAt: now.Add(120 * time.Second)}
	sign := func(p upgradegrant.Payload) []byte {
		envelope, err := signer.SignUpgrade(p)
		check(err)
		return encoded(envelope)
	}
	good := sign(payload)
	var sessions, posts atomic.Int32
	type response struct {
		admin bool
		code  int
		reply []byte
		extra string
	}
	var scenario atomic.Pointer[response]
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := scenario.Load()
		cookie, err := r.Cookie("__Host-shapebox")
		if cfg == nil || err != nil || cookie.Value != "test-session" || r.URL.RawQuery != "" {
			t.Error("unexpected request")
			w.WriteHeader(403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/session":
			sessions.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"id": actor, "platform_admin": cfg.admin}, "csrf": "test-csrf", "expires_at": now.Add(time.Hour)})
		case "POST /v1/nodes/" + node + "/upgrade-authorize":
			posts.Add(1)
			body, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(body, want) || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("X-CSRF-Token") != "test-csrf" || r.Header.Get("Content-Type") != "application/json" {
				t.Error("changed proposal or session")
			}
			if cfg.code == 307 {
				w.Header().Set("Location", "/v1/nodes/"+node+"/upgrade-authorize")
			}
			if cfg.extra != "" {
				w.Header().Add(cfg.extra, "unexpected")
			}
			w.WriteHeader(cfg.code)
			_, _ = w.Write(cfg.reply)
		default:
			t.Error("unexpected endpoint")
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	root, err := filepath.EvalSymlinks(t.TempDir())
	check(err)
	check(os.Chmod(root, 0700))
	ca := filepath.Join(root, "server.pem")
	check(os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	client, err := Open(Config{Origin: server.URL, StateDirectory: filepath.Join(root, "admin"), CAFile: ca})
	check(err)
	defer client.Close()
	client.session = session{1, server.URL, actor, "test-session", "test-csrf", now.Add(time.Hour)}
	target := UpgradeAuthorizationTarget{Version: 1, Origin: server.URL, Actor: actor, KeySHA256: digest([]byte(request)), Class: "ii", Proposal: input, ExecutionPublicKey: signer.PublicKey(),
		CPSchemaVersion: payload.CPSchemaVersion, CPRelease: payload.CPRelease, PreviousRelease: payload.PreviousRelease, StoppedMachines: payload.StoppedMachines, Artifacts: art}
	path := filepath.Join(root, "review.json")
	file := encoded(target)
	pin := digest(file)
	check(os.WriteFile(path, file, 0600))
	ask := func(t *testing.T, ctx context.Context, n, k, f, sha string, result response, gets, sends int32, valid bool) {
		t.Helper()
		sessions.Store(0)
		posts.Store(0)
		scenario.Store(&result)
		got, err := client.AuthorizeUpgrade(ctx, n, k, f, sha)
		if sessions.Load() != gets || posts.Load() != sends || valid != (err == nil) || valid && !bytes.Equal(got, good) || !valid && (got != nil || err != errUpgradeAuthorization) {
			t.Fatalf("unexpected result, sessions %d submissions %d success %t", sessions.Load(), posts.Load(), err == nil)
		}
	}
	ok := response{admin: true, code: 200, reply: good}
	exact := func(t *testing.T, r response, valid bool) {
		ask(t, t.Context(), node, request, path, pin, r, 1, 1, valid)
	}
	exact(t, ok, true)
	ask(t, t.Context(), node, "different-key", path, pin, ok, 0, 0, false)
	ask(t, t.Context(), actor, request, path, pin, ok, 0, 0, false)
	ask(t, t.Context(), node, request, path, hash, ok, 0, 0, false)
	stop, cancel := context.WithCancel(t.Context())
	cancel()
	ask(t, stop, node, request, path, pin, ok, 0, 0, false)
	alias := path + ".link"
	check(os.Symlink(path, alias))
	ask(t, t.Context(), node, request, alias, pin, ok, 0, 0, false)
	check(os.Chmod(path, 0644))
	ask(t, t.Context(), node, request, path, pin, ok, 0, 0, false)
	check(os.Chmod(path, 0600))
	other := path + ".hardlink"
	check(os.Link(path, other))
	ask(t, t.Context(), node, request, path, pin, ok, 0, 0, false)
	check(os.Remove(other))
	change := func(fn func(*UpgradeAuthorizationTarget)) []byte { v := target; fn(&v); return encoded(v) }
	for name, b := range map[string][]byte{
		"alternate encoding": append(bytes.Clone(file), '\n'),
		"duplicate key":      append([]byte(`{"version":1,`), file[1:]...),
		"origin":             change(func(v *UpgradeAuthorizationTarget) { v.Origin += "/other" }),
		"administrator":      change(func(v *UpgradeAuthorizationTarget) { v.Actor = node }),
		"class":              change(func(v *UpgradeAuthorizationTarget) { v.Class = "i" }),
		"identity":           change(func(v *UpgradeAuthorizationTarget) { v.ExecutionPublicKey = "invalid" }),
		"proposal":           change(func(v *UpgradeAuthorizationTarget) { v.Proposal.ValiditySeconds = 1801 }),
		"catalog":            change(func(v *UpgradeAuthorizationTarget) { v.PreviousRelease = v.CPRelease }),
		"helper":             change(func(v *UpgradeAuthorizationTarget) { v.Artifacts.Helper = "" }),
	} {
		t.Run(name, func(t *testing.T) {
			check(os.WriteFile(path, b, 0600))
			ask(t, t.Context(), node, request, path, digest(b), ok, 0, 0, false)
		})
	}
	check(os.WriteFile(path, file, 0600))
	ask(t, t.Context(), node, request, path, pin, response{admin: false, code: 200, reply: good}, 1, 0, false)
	for _, code := range []int{201, 307, 409, 503} {
		exact(t, response{admin: true, code: code, reply: good}, false)
	}
	for _, header := range []string{"Cache-Control", "Content-Type", "Content-Encoding"} {
		t.Run(header, func(t *testing.T) {
			r := ok
			r.extra = header
			exact(t, r, false)
		})
	}
	for name, raw := range map[string][]byte{
		"partial":   good[:len(good)-1],
		"newline":   append(bytes.Clone(good), '\n'),
		"duplicate": append([]byte(`{"payload":{},`), good[1:]...),
		"signature": bytes.Replace(good, []byte(`"signature":"`), []byte(`"signature":"A`), 1),
		"oversize":  bytes.Repeat([]byte("x"), 16<<10+1),
	} {
		t.Run(name, func(t *testing.T) { exact(t, response{admin: true, code: 200, reply: raw}, false) })
	}
	for name, edit := range map[string]func(*upgradegrant.Payload){
		"wrong node":   func(p *upgradegrant.Payload) { p.NodeID = actor },
		"wrong policy": func(p *upgradegrant.Payload) { p.PolicyID = node },
		"generation":   func(p *upgradegrant.Payload) { p.GenerationSHA256 = hash },
		"manifest":     func(p *upgradegrant.Payload) { p.ManifestSHA256 = hash },
		"wrong helper": func(p *upgradegrant.Payload) { p.Artifacts.Helper = digest([]byte("changed")) },
		"maintenance":  func(p *upgradegrant.Payload) { p.StoppedMachines++ },
		"schema":       func(p *upgradegrant.Payload) { p.CPSchemaVersion++ },
		"release":      func(p *upgradegrant.Payload) { p.CPRelease = "v0.3.0" },
		"predecessor":  func(p *upgradegrant.Payload) { p.PreviousRelease = "" },
		"duration":     func(p *upgradegrant.Payload) { p.ExpiresAt = p.ExpiresAt.Add(time.Second) },
		"expired": func(p *upgradegrant.Payload) {
			p.IssuedAt = now.Add(-time.Hour)
			p.ExpiresAt = p.IssuedAt.Add(120 * time.Second)
		},
		"future": func(p *upgradegrant.Payload) {
			p.IssuedAt = now.Add(time.Hour)
			p.ExpiresAt = p.IssuedAt.Add(120 * time.Second)
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := payload
			edit(&p)
			exact(t, response{admin: true, code: 200, reply: sign(p)}, false)
		})
	}
	// Reconciliation is a new, explicit invocation with the same inputs.
	exact(t, ok, true)
	exact(t, response{admin: true, code: 401, reply: good}, false)
	ask(t, t.Context(), node, request, path, pin, ok, 0, 0, false)
}
