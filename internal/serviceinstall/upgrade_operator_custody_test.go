//go:build linux || darwin

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Use separate test identities and a fresh authenticated loopback connection
// on every call, including both independent reads during archive verification.
func custodyTLSFixture(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	now := time.Now()
	_, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Pin test authority"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	raw, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err = x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	issue := func(serial int64, name string, usage x509.ExtKeyUsage) tls.Certificate {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(serial), DNSNames: []string{name}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, pub, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	custodian := issue(2, "custodian.test", x509.ExtKeyUsageServerAuth)
	operator := issue(3, "operator.test", x509.ExtKeyUsageClientAuth)

	client := &tls.Config{
		Certificates: []tls.Certificate{operator}, RootCAs: pool, ServerName: "custodian.test",
		NextProtos: []string{upgradegrant.CustodyALPN}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
	}
	server := &tls.Config{
		Certificates: []tls.Certificate{custodian}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert,
		NextProtos: []string{upgradegrant.CustodyALPN}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
	}
	return client, server
}

func TestOperatorPinCustody(t *testing.T) {
	clientTLS, serverTLS := custodyTLSFixture(t)
	clientPin := sha256.Sum256(clientTLS.Certificates[0].Certificate[0])
	serverPin := sha256.Sum256(serverTLS.Certificates[0].Certificate[0])
	for _, fault := range []string{"cold_reopen", "wrong_node", "wrong_plan", "read_only", "duplicate", "wrong_archive", "wrong_request_hash", "wrong_echo"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			local, remote := t.TempDir(), t.TempDir()
			must(os.Chmod(local, 0700))
			must(os.Chmod(remote, 0700))
			node, plan := strings.Repeat("a", 32), hash([]byte("plan"))
			now := time.Now().UTC().Truncate(time.Second)
			c := upgradegrant.RollbackHeartbeatConfirmation{Registration: upgradegrant.RollbackHeartbeatRegistration{
				Node: node, Certificate: [32]byte{1}, Expires: now.Add(time.Hour), Sequence: 3,
				Generation: hash([]byte("restored")), SourceGeneration: hash([]byte("original")),
				Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: hash([]byte("receipt")), PlanSHA256: plan, AuthorizationSHA256: hash([]byte("authorization"))},
				IssuerHeadSHA256: hash([]byte("issuer")), RollbackIntentSHA256: hash([]byte("intent")),
				Intent: now.Add(-time.Hour), RollbackIntent: now.Add(-time.Minute),
			}, Invocation: strings.Repeat("b", 32), AcceptedAt: now}

			// The custodian obtains node and plan from independent configuration.
			// Reopen its directory for each request so no previous handle supplies a pin.
			var replies []<-chan error
			connect := func(allow bool) OperatorPinClient {
				return OperatorPinClient{Node: node, Plan: plan, Open: func(step context.Context) (*upgradegrant.CustodyStream, error) {
					listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
					if err != nil {
						return nil, err
					}
					defer listener.Close()
					end, _ := ctx.Deadline()
					if err = listener.SetDeadline(end); err != nil {
						return nil, err
					}
					conn, err := (&net.Dialer{}).DialContext(step, "tcp4", listener.Addr().String())
					if err != nil {
						return nil, err
					}
					peer, err := listener.AcceptTCP()
					if err != nil {
						conn.Close()
						return nil, err
					}
					reply := make(chan error, 1)
					replies = append(replies, reply)
					go func() {
						defer peer.Close()
						stream, err := upgradegrant.OpenCustodyStream(ctx, tls.Server(peer, serverTLS), clientPin)
						if err != nil {
							reply <- err
							return
						}
						defer stream.Close()
						if fault == "wrong_request_hash" || fault == "wrong_echo" {
							raw, err := stream.Read(ctx)
							var request operatorPinRequest
							if err != nil || !canonicalUpgradeRecord(string(raw), &request) || request.Operation != "publish" || !request.valid(confirmationPin) {
								reply <- ErrRecoveryRequired
								return
							}
							result := operatorPinReply{Version: 1, RequestSHA256: hash(raw), Digest: request.Digest}
							if fault == "wrong_request_hash" {
								result.RequestSHA256 = hash(nil)
							} else {
								result.Digest = hash(nil)
							}
							body, err := json.Marshal(result)
							if err == nil {
								err = stream.Write(ctx, body)
							}
							reply <- err
							return
						}
						dir, err := os.Open(remote)
						if err != nil {
							reply <- err
							return
						}
						err = ServeOperatorPin(ctx, stream, dir, node, plan, allow)
						if e := dir.Close(); err == nil {
							err = e
						}
						reply <- err
					}()
					return upgradegrant.OpenCustodyStream(step, tls.Client(conn, clientTLS), serverPin)
				}}
			}
			check := func(count int, success bool) {
				t.Helper()
				if len(replies) != count {
					t.Fatal("unexpected custody requests", len(replies), count)
				}
				for _, ch := range replies {
					select {
					case err := <-ch:
						if (err == nil) != success {
							t.Fatal("wrong custodian outcome", err)
						}
					case <-ctx.Done():
						t.Fatal("custody exchange timed out")
					}
				}
				replies = nil
			}
			writer := connect(fault != "read_only")
			dir, err := os.Open(local)
			must(err)
			a := writer.Archive(dir)
			err = a.Retain(ctx, c)
			must(dir.Close())
			if fault == "wrong_request_hash" || fault == "wrong_echo" {
				if err == nil {
					t.Fatal("mismatched publication acknowledgement accepted")
				}
				check(1, true)
				return
			}
			if fault == "read_only" {
				if err == nil {
					t.Fatal("reader published a pin")
				}
				check(1, false)
				entries, e := os.ReadDir(remote)
				must(e)
				if len(entries) != 0 {
					t.Fatal("refusal wrote custody data")
				}
				return
			}
			must(err)
			check(3, true)
			path := filepath.Join(local, plan+".confirmation")
			data, err := os.ReadFile(path)
			must(err)
			if fault == "duplicate" {
				if writer.Publish(ctx, hash([]byte("replacement"))) == nil {
					t.Fatal("replaced existing pin")
				}
				check(1, false)
			}
			reader := connect(false)
			switch fault {
			case "wrong_node":
				reader.Node = strings.Repeat("d", 32)
			case "wrong_plan":
				reader.Plan = hash([]byte("another plan"))
			case "wrong_archive":
				c.Registration.Sequence++
				must(os.WriteFile(path, upgradeJSON(t, storedOperatorConfirmation{Version: 1, Confirmation: c}), 0600))
			}
			// No writer callback, previous archive descriptor or cached digest remains.
			reopened, err := os.Open(local)
			must(err)
			defer reopened.Close()
			read := OperatorConfirmationArchive{Directory: reopened, Node: node, Plan: plan, Current: reader.Current}
			got, err := read.Load(ctx)
			switch fault {
			case "wrong_node", "wrong_plan", "wrong_archive":
				if err == nil || got != (upgradegrant.RollbackHeartbeatConfirmation{}) {
					t.Fatal("inconsistent observation released")
				}
				check(1, fault == "wrong_archive")
			default:
				if err != nil || got != c {
					t.Fatal("cold archive verification failed", err)
				}
				check(2, true)
				pin, err := reader.Current(ctx)
				if err != nil || pin != hash(data) {
					t.Fatal("wrong independent digest", err)
				}
				check(1, true)
			}
		})
	}
}
