package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/userclient"
)

// Construct the v2 wire statement independently of the issuer.
func cliApprovalStatement(t *testing.T, key [32]byte) []byte {
	t.Helper()
	var wire struct {
		Pins struct {
			Scope struct {
				Installation struct {
					PlanFile, Intent, Complete, DataIdentity, Enrollment [32]byte
				}
				Schema, Actor, NodeID, GenerationSHA256, InstallPlanSHA256, Challenge, QualificationChallengeID string
				Snapshot                                                                                        uint64
				Key                                                                                             [32]byte
			}
			SecondAdmin string
			Keys        [2][32]byte
			Tip         teardownproof.AssignmentAnchor
		}
		AssignmentsSHA256                string
		InventorySHA256, SignatureSHA256 [32]byte
	}
	s := &wire.Pins.Scope
	i := &s.Installation
	i.PlanFile, i.Intent, i.Complete, i.DataIdentity, i.Enrollment = [32]byte{1}, [32]byte{2}, [32]byte{3}, [32]byte{4}, [32]byte{5}
	s.Schema, s.Actor, s.NodeID, s.Snapshot, s.Key = "public", "admin", "node", 1, [32]byte{6}
	s.GenerationSHA256, s.InstallPlanSHA256 = strings.Repeat("a", 64), strings.Repeat("b", 64)
	s.Challenge, s.QualificationChallengeID = strings.Repeat("c", 64), strings.Repeat("d", 32)
	wire.Pins.SecondAdmin, wire.Pins.Keys = "second", [2][32]byte{{7}, key}
	wire.Pins.Tip = teardownproof.AssignmentAnchor{NodeID: s.NodeID, InstallPlanSHA256: s.InstallPlanSHA256, GenerationSHA256: s.GenerationSHA256, Seq: 2, Hash: [32]byte{8}}
	wire.InventorySHA256, wire.SignatureSHA256 = [32]byte{9}, [32]byte{10}
	b, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte("shapebox/teardown-export-approval/v2\x00"), b...)
}

func TestUserTeardownApproval(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	statement := cliApprovalStatement(t, [32]byte(public))
	signature := ed25519.Sign(private, statement)
	digest := func(b []byte) string {
		h := sha256.Sum256(b)
		return hex.EncodeToString(h[:])
	}
	pin, key := digest(statement), hex.EncodeToString(public)
	encoded := base64.StdEncoding.EncodeToString(signature)
	body := `{"statement_sha256":"` + pin + `","signature":"` + encoded + `"}`
	reply := `{"accepted":true,"statement_sha256":"` + pin + `"}` + "\n"
	var checks, posts atomic.Int32
	var revoke, refuse atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.RequestURI == "/v1/login" {
			http.SetCookie(w, &http.Cookie{Name: "__Host-shapebox", Value: "test-cookie", Path: "/", Secure: true, HttpOnly: true})
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]string{"id": "second"}, "csrf": "test-csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		if cookie, err := r.Cookie("__Host-shapebox"); err != nil || cookie.Value != "test-cookie" || r.TLS == nil {
			t.Error("missing administrator session")
		}
		if r.Method == http.MethodGet && r.RequestURI == "/v1/session" {
			admin := checks.Add(1) != 2 || !revoke.Load()
			json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"id": "second", "platform_admin": admin}, "csrf": "test-csrf", "expires_at": time.Now().Add(time.Hour)})
			return
		}
		if posts.Add(1) != 1 || checks.Load() != 2 || r.Method != http.MethodPost || r.RequestURI != "/v1/admin/teardown-approval" ||
			r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("X-CSRF-Token") != "test-csrf" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("unexpected approval submission")
		}
		if got, err := io.ReadAll(r.Body); err != nil || string(got) != body {
			t.Error("unexpected approval body")
		}
		if refuse.Load() {
			w.WriteHeader(http.StatusConflict)
			io.WriteString(w, "test-cookie test-csrf "+body)
			return
		}
		io.WriteString(w, reply)
	}))
	defer server.Close()
	dir := streamTestDir(t)
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ca := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	state := filepath.Join(dir, "client")
	client, err := userclient.Open(userclient.Config{Origin: server.URL, CAFile: ca, StateDirectory: state})
	if err != nil {
		t.Fatal(err)
	}
	err = client.Login(t.Context(), "second@example.test", "password")
	client.Close()
	if err != nil {
		t.Fatal(err)
	}
	base := []string{"teardown-approve", "--origin", server.URL, "--ca-file", ca, "--state-dir", state,
		"--statement", write("statement", statement), "--statement-sha256", pin, "--public-key", key, "--signature", write("signature", signature)}
	change := func(flag, value string) []string {
		args := slices.Clone(base)
		args[slices.Index(args, flag)+1] = value
		return args
	}
	runCase := func(name string, args []string) {
		t.Run(name, func(t *testing.T) {
			checks.Store(0)
			posts.Store(0)
			revoke.Store(name == "revoked")
			refuse.Store(name == "refused")
			var out bytes.Buffer
			err := userCommandInput(args, strings.NewReader("private-stdin"), &out)
			wantPosts := int32(0)
			if name == "accepted" || name == "refused" {
				wantPosts = 1
			}
			wantChecks := int32(0)
			if name == "noncanonical" {
				wantChecks = 1
			} else if name == "revoked" || wantPosts == 1 {
				wantChecks = 2
			}
			if posts.Load() != wantPosts || checks.Load() != wantChecks {
				t.Fatal("unexpected session checks or approval attempts", checks.Load(), posts.Load())
			}
			if name == "accepted" {
				if err != nil || out.String() != reply {
					t.Fatal("missing exact approval receipt")
				}
				return
			}
			if err == nil || out.Len() != 0 {
				t.Fatal("invalid approval succeeded or produced output")
			}
			for _, secret := range []string{"test-cookie", "test-csrf", "private-stdin", "teardown-export-approval/v2", string(signature), encoded, hex.EncodeToString(signature)} {
				if strings.Contains(err.Error(), secret) {
					t.Fatal("approval error disclosed private data")
				}
			}
		})
	}
	runCase("accepted", base)
	for i := 1; i < len(base); i += 2 {
		flag := strings.TrimPrefix(base[i], "--")
		runCase("missing_"+flag, slices.Delete(slices.Clone(base), i, i+2))
		runCase("duplicate_"+flag, append(slices.Clone(base), base[i:i+2]...))
	}
	runCase("extra", append(slices.Clone(base), "extra"))
	runCase("unknown", append(slices.Clone(base), "--dev-loopback"))
	runCase("http", change("--origin", strings.Replace(server.URL, "https:", "http:", 1)))
	runCase("wrong_digest", change("--statement-sha256", strings.Repeat("0", 64)))
	runCase("uppercase_digest", change("--statement-sha256", strings.ToUpper(pin)))
	runCase("wrong_key", change("--public-key", strings.Repeat("1", 64)))
	runCase("uppercase_key", change("--public-key", strings.ToUpper(key)))
	runCase("short_signature", change("--signature", write("short", signature[:63])))
	runCase("long_signature", change("--signature", write("long", append(slices.Clone(signature), '\n'))))
	runCase("wrong_signature", change("--signature", write("wrong", ed25519.Sign(private, []byte(pin)))))
	other := append(bytes.Clone(statement), '\n')
	args := change("--statement", write("noncanonical", other))
	args[slices.Index(args, "--statement-sha256")+1] = digest(other)
	args[slices.Index(args, "--signature")+1] = write("other-signature", ed25519.Sign(private, other))
	runCase("noncanonical", args)
	// A relative path would resolve to the correct bytes if it were accepted.
	t.Chdir(dir)
	for _, input := range []string{"statement", "signature"} {
		path := filepath.Join(dir, input)
		flag := "--" + input
		runCase("relative_"+input, change(flag, input))
		if err := os.Symlink(path, path+".link"); err != nil {
			t.Fatal(err)
		}
		runCase("symlink_"+input, change(flag, path+".link"))
		if err := os.Link(path, path+".hard"); err != nil {
			t.Fatal(err)
		}
		runCase("hardlink_"+input, base)
		if err := os.Remove(path + ".hard"); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		runCase("public_"+input, base)
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
	}
	runCase("revoked", base)
	runCase("refused", base)
}
