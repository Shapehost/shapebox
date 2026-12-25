package nodeclient

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/shapehost/shapebox/internal/nodepki"
)

func TestRotationRequiresDurableIdentity(t *testing.T) {
	checkIdentityInstall(t, false)
}

func TestCertificateRecoveryRequiresDurableIdentity(t *testing.T) {
	checkIdentityInstall(t, true)
}

func checkIdentityInstall(t *testing.T, recovery bool) {
	t.Helper()
	for _, tc := range []struct {
		name              string
		directory, reopen bool
	}{
		{"file_sync_retry", false, false},
		{"directory_sync_retry", true, false},
		{"file_sync_reopen", false, true},
		{"directory_sync_reopen", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const token = "protected-recovery-token"
			var requests, acks atomic.Int32
			var csr, old, leaf []byte
			ready := make(chan struct{})
			rotation := strings.Repeat("a", 32)
			cfg, c, ca, key := certificateReplacementFixture(t, recovery, func(w http.ResponseWriter, r *http.Request, ca, _ []byte) {
				<-ready
				var in map[string]string
				if json.NewDecoder(r.Body).Decode(&in) != nil {
					t.Error("invalid identity request")
					w.WriteHeader(400)
					return
				}
				if recovery {
					if r.URL.Path != "/v1/node-certificate-recoveries/redeem" || in["token"] != token {
						t.Error("unexpected recovery request")
					}
				} else {
					ack := r.URL.Path == "/v1/nodes/rotate/ack"
					want := old
					if ack {
						want = leaf
					}
					block, _ := pem.Decode(want)
					if block == nil || len(r.TLS.PeerCertificates) == 0 || !bytes.Equal(block.Bytes, r.TLS.PeerCertificates[0].Raw) || in["rotation_key"] != rotation {
						t.Error("wrong rotation identity or request key")
					}
					if ack {
						acks.Add(1)
						json.NewEncoder(w).Encode(map[string]bool{"acknowledged": true})
						return
					}
					if r.URL.Path != "/v1/nodes/rotate" {
						t.Error("unexpected rotation request")
					}
				}
				if in["csr_pem"] != string(csr) {
					t.Error("replacement changed CSR")
				}
				requests.Add(1)
				json.NewEncoder(w).Encode(issuedIdentity{NodeID: strings.Repeat("1", 32), CertificatePEM: string(leaf), CAPEM: string(ca)})
			})
			defer func() { c.Close() }()
			old = bytes.Clone(c.state.CertificatePEM)
			fp, err := fingerprint(old)
			if err != nil {
				t.Fatal(err)
			}
			stagedKey, stagedCSR, err := nodepki.GenerateKeyCSR()
			if err != nil {
				t.Fatal(err)
			}
			progress := &qualificationProgress{Key: strings.Repeat("b", 32), Generation: strings.Repeat("c", 64)}
			c.state.Qualification = progress
			view := c.qualificationViewLocked(progress)
			preserved := recoveryPreserved(c.state)
			c.state.Pending = &pendingRotation{Key: rotation, KeyPEM: stagedKey, CSRPEM: stagedCSR, OldFingerprint: fp}
			if err := c.save(); err != nil {
				t.Fatal(err)
			}
			previous := c.state
			csr = stagedCSR
			if recovery {
				if _, err := c.PrepareCertificateRecovery(t.Context()); err != nil {
					t.Fatal(err)
				}
				p, err := c.readCertificateRecovery()
				if err != nil {
					t.Fatal(err)
				}
				csr = p.CSRPEM
			}
			leaf = recoveryTestLeaf(t, ca, key, csr, c.state.NodeID, false)
			close(ready)
			install := func() error {
				if !recovery {
					return c.Rotate(t.Context())
				}
				_, err := c.RedeemCertificateRecovery(t.Context(), token)
				return err
			}
			// The first write is the rotation request or recovery receipt.
			// Fail only the subsequent identity installation.
			fault := errors.New("injected replacement sync error")
			barriers := 0
			journalSyncHook = func(f *os.File) error {
				info, err := f.Stat()
				if err != nil {
					return err
				}
				if info.IsDir() == tc.directory {
					barriers++
					if barriers == 2 {
						return fault
					}
				}
				return nil
			}
			t.Cleanup(func() { journalSyncHook = nil })
			err = install()
			journalSyncHook = nil
			if !errors.Is(err, fault) || barriers != 2 || requests.Load() != 1 || acks.Load() != 0 {
				t.Fatal("expected interrupted identity installation", err)
			}
			if !recovery {
				if due, dueErr := c.RotationDue(); !RotationInstallFailed(err) || !Retryable(err) || dueErr != nil || !due {
					t.Fatal("agent cannot retry local rotation installation", err, dueErr)
				}
			}
			if !bytes.Equal(c.state.CertificatePEM, old) || !bytes.Equal(c.state.KeyPEM, previous.KeyPEM) ||
				!bytes.Equal(c.state.CSRPEM, previous.CSRPEM) || c.state.Pending != previous.Pending || previous.Pending.Installed {
				t.Fatal("failed installation published a replacement")
			}
			path := filepath.Join(cfg.StateDirectory, "identity.json")
			visible := readFile(t, path)
			var disk state
			if json.Unmarshal(visible, &disk) != nil || bytes.Equal(disk.CertificatePEM, leaf) != tc.directory || bytes.Equal(disk.CertificatePEM, old) == tc.directory {
				t.Fatal("unexpected identity at failed barrier")
			}
			if !errors.Is(c.Heartbeat(t.Context()), errIdentityUnconfirmed) || !errors.Is(c.save(), errIdentityUnconfirmed) || !bytes.Equal(readFile(t, path), visible) {
				t.Fatal("unconfirmed installation allowed a stale write")
			}
			if err := c.RecoverQualification(t.Context()); !errors.Is(err, errIdentityUnconfirmed) {
				t.Fatal("retirement during uncertain installation", err)
			}
			c.mu.Lock()
			_, _, prepareErr := c.prepareQualificationLocked(strings.Repeat("d", 64), false)
			c.mu.Unlock()
			if !errors.Is(prepareErr, errIdentityUnconfirmed) {
				t.Fatal("qualification changed during uncertain installation", prepareErr)
			}
			if err := c.commitQualification(progress, &view, func() {
				t.Fatal("in-flight qualification committed during uncertain installation")
			}); !errors.Is(err, errIdentityUnconfirmed) {
				t.Fatal("unexpected qualification commit result", err)
			}
			if c.qualificationEpoch != view.epoch || progress.RetirementKey != "" || c.state.Qualification != progress ||
				recoveryPreserved(c.state) != preserved || c.state.Pending != previous.Pending || previous.Pending.Installed {
				t.Fatal("refusal changed recovery or qualification state")
			}
			if tc.reopen {
				c.Close()
				reopened, err := Open(cfg)
				if err != nil {
					t.Fatal(err)
				}
				c = reopened
			}
			if err := install(); err != nil {
				t.Fatal(err)
			}
			want := int32(1)
			if recovery || (tc.reopen && !tc.directory) {
				want++
			}
			if requests.Load() != want || (recovery && acks.Load() != 0) || (!recovery && acks.Load() != 1) {
				t.Fatal("unexpected issuance or acknowledgement count", requests.Load(), acks.Load())
			}
			if !bytes.Equal(c.state.CertificatePEM, leaf) || !bytes.Equal(c.state.CSRPEM, csr) ||
				recoveryPreserved(c.state) != preserved || c.state.Pending != nil || c.unconfirmed != nil {
				t.Fatal("retry lost the replacement or unrelated state")
			}
			if raw, err := json.Marshal(c.state); err != nil || !bytes.Equal(raw, readFile(t, path)) {
				t.Fatal("retry left different identities in memory and on disk")
			}
		})
	}
}
