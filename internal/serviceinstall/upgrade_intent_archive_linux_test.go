package serviceinstall

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Reopen the protected archive independently. Each custodian request uses
// a fresh pinned TLS session over an in-memory pipe. Only the server chooses
// its directory, node, plan, role and permission to publish.
func intentArchiveFixture(t *testing.T, node, plan string, loseReply bool) (upgradeIntentArchive, upgradeIntentArchive, *os.File) {
	t.Helper()
	writer, reader, custodian, _ := openIntentTestArchive(t, node, plan, loseReply, t.TempDir(), t.TempDir())
	return writer, reader, custodian
}

func openIntentTestArchive(t *testing.T, node, plan string, loseReply bool, local, remote string) (upgradeIntentArchive, upgradeIntentArchive, *os.File, UpgradeEndpoint) {
	t.Helper()
	open := func(path string) *os.File {
		t.Helper()
		f, err := os.Open(path)
		journalOK(t, err)
		t.Cleanup(func() { f.Close() })
		return f
	}
	journalOK(t, os.Chmod(local, 0700))
	journalOK(t, os.Chmod(remote, 0700))
	writer, reader, custodian := open(local), open(local), open(remote)
	clientTLS, serverTLS := custodyTLSFixture(t)
	clientPin := sha256.Sum256(clientTLS.Certificates[0].Certificate[0])
	serverPin := sha256.Sum256(serverTLS.Certificates[0].Certificate[0])
	var peers sync.WaitGroup
	t.Cleanup(peers.Wait)
	client := func(allow bool) IntentPinClient {
		return IntentPinClient{Node: node, Plan: plan, Open: func(step context.Context) (*upgradegrant.CustodyStream, error) {
			conn, peer := net.Pipe()
			peers.Add(1)
			go func() {
				defer peers.Done()
				defer peer.Close()
				wire := &witnessReplyConn{Conn: peer}
				stream, err := upgradegrant.OpenCustodyStream(step, tls.Server(wire, serverTLS), clientPin)
				if err != nil {
					return
				}
				wire.drop.Store(allow && loseReply)
				ServeIntentPin(step, stream, custodian, node, plan, allow)
			}()
			return upgradegrant.OpenCustodyStream(step, tls.Client(conn, clientTLS), serverPin)
		}}
	}
	endpoint := UpgradeEndpoint{Address: "custodian.test:443", ServerName: clientTLS.ServerName, Roots: clientTLS.RootCAs,
		Identity: clientTLS.Certificates[0], Peer: serverPin}
	return upgradeIntentArchive{dir: writer, pin: client(true)}, upgradeIntentArchive{dir: reader, pin: client(false)}, custodian, endpoint
}

func TestUpgradeIntentArchive(t *testing.T) {
	for _, name := range []string{"cold", "lost reply", "read only", "wrong role", "wrong observation", "wrong time", "file sync", "directory sync",
		"missing owner binding", "missing pin", "copied pin", "truncated", "replacement", "during read", "changed pin"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			at := time.Now().UTC()
			e := upgradePlanEvidence{NodeID: strings.Repeat("a", 32)}
			observation := upgradeJSON(t, e)
			scope := upgradeLaunchScope{node: e.NodeID, reviewed: hash([]byte("plan")), observation: hash(observation), forward: at.Add(time.Minute)}
			proof := string(upgradeJSON(t, upgradeHistoricalProof{upgradePlanEvidence: e, IntentTime: at}))
			admission := hash([]byte("reviewed admission"))
			writer, reader, remote := intentArchiveFixture(t, scope.node, scope.reviewed, name == "lost reply")
			local := filepath.Join(reader.dir.Name(), scope.reviewed+".intent")
			pin := filepath.Join(remote.Name(), scope.reviewed+".intent.pin")
			if name == "wrong role" {
				for _, role := range []pinRole{confirmationPin, witnessPin} {
					if _, err := OperatorPinClient(writer.pin).exchange(ctx, role, true, hash(nil)); err != ErrRecoveryRequired {
						t.Fatal("accepted another custodian role")
					}
				}
				if _, err := os.Lstat(pin); !os.IsNotExist(err) {
					t.Fatal("unexpected pin after refusal")
				}
				return
			}
			if name == "read only" {
				writer = reader
			}
			if name == "wrong observation" {
				scope.observation = hash(nil)
			}
			if name == "wrong time" {
				at = at.Add(-time.Second)
			}
			syncFile := func(f *os.File) error {
				if name == "file sync" && f != writer.dir || name == "directory sync" && f == writer.dir {
					return unix.EIO
				}
				return f.Sync()
			}
			err := writer.retain(ctx, scope, admission, at, proof, syncFile)
			switch name {
			case "read only", "wrong observation", "wrong time", "file sync", "directory sync":
				if err != ErrRecoveryRequired {
					t.Fatal("uncertain reservation accepted")
				}
				if _, stat := os.Lstat(pin); !os.IsNotExist(stat) {
					t.Fatal("published an uncertain reservation")
				}
				if _, err := reader.load(ctx); err != ErrRecoveryRequired {
					t.Fatal("local evidence replaced the custodian")
				}
				return
			case "lost reply":
				if err != ErrRecoveryRequired {
					t.Fatal("acknowledged a lost publication")
				}
			default:
				journalOK(t, err)
			}
			if writer.retain(ctx, scope, admission, at, proof, (*os.File).Sync) != ErrRecoveryRequired {
				t.Fatal("reused an occupied name")
			}
			replace := func() {
				raw, err := os.ReadFile(local)
				journalOK(t, err)
				journalOK(t, os.Rename(local, local+".old"))
				journalOK(t, os.WriteFile(local, raw, 0600))
			}
			switch name {
			case "missing owner binding":
				reader.owner = hash([]byte("independent owner slot"))
			case "missing pin":
				journalOK(t, os.Remove(pin))
			case "copied pin":
				other := operatorPinStore{role: witnessPin, dir: remote, node: scope.node, plan: scope.reviewed, syncFile: (*os.File).Sync}
				journalOK(t, other.publish(ctx, hash(nil)))
				journalOK(t, os.Rename(filepath.Join(remote.Name(), other.filename()), pin))
			case "truncated":
				journalOK(t, os.WriteFile(local, []byte("{"), 0600))
			case "replacement":
				replace()
			case "during read", "changed pin":
				open := reader.pin.Open
				reads := 0
				reader.pin.Open = func(step context.Context) (*upgradegrant.CustodyStream, error) {
					reads++
					if reads == 2 {
						if name == "during read" {
							replace()
						} else {
							other := storedOperatorPin{Version: 3, Node: scope.node, Plan: scope.reviewed, Digest: hash(nil)}
							journalOK(t, os.WriteFile(pin, upgradeJSON(t, other), 0600))
						}
					}
					return open(step)
				}
			}
			got, err := reader.load(ctx)
			if name == "cold" || name == "lost reply" {
				if err != nil || got.At != at || got.Historical != hash([]byte(proof)) || got.Admission != admission {
					t.Fatal("lost original reservation", err)
				}
			} else if err != ErrRecoveryRequired || got != (reservedUpgradeIntent{}) {
				t.Fatal("released changed or incomplete evidence", err)
			}
		})
	}
}
