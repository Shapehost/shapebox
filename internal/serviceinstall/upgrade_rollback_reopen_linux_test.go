package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const promotionReaderEnv = "SHAPEBOX_TEST_PROMOTION_READER"

// Keep the approvals and latest digests outside the stores being read.
// The fresh reader receives public verification inputs and paths only.
type promotionReaderInput struct {
	Data, Archive, Pins   string
	Previous, Latest      string
	Observation           coldObservationPin
	Node, Manifest, Agent string
	Initial               upgradeInitialInstall
	Releases              map[string]upgradeReleaseArchive
	Witness, Issuer       ed25519.PublicKey
	Prefix                upgradeIssuerHead
	Rows                  []string
}

type promotionReaderMessage struct {
	Nonce         [32]byte
	Done, Refused bool
	Digest        string
}

type promotionIssuerReply struct {
	Head      upgradeIssuerHead
	Signature []byte
}

func TestRollbackPromotionReader(t *testing.T) {
	if os.Getenv(promotionReaderEnv) != "1" {
		t.Skip("child of the signed rollback replay")
	}
	dec, enc := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	var in promotionReaderInput
	journalOK(t, dec.Decode(&in))
	data, err := lockData(in.Data)
	journalOK(t, err)
	defer data.Close()
	_, err = lockedUpgradeDataStamp(data)
	journalOK(t, err)
	open := func(path string) *os.File {
		dir, err := os.Open(path)
		journalOK(t, err)
		t.Cleanup(func() { dir.Close() })
		return dir
	}
	archive := inventoryArchive{dir: open(in.Archive), node: in.Node, witness: in.Witness, syncFile: (*os.File).Sync}
	pins := inventoryPins{dir: open(in.Pins), anchor: in.Previous, syncFile: (*os.File).Sync}
	catalog := upgradeCurrentSource{NodeID: in.Node, Initial: in.Initial, Releases: in.Releases, Witness: in.Witness, rollbackSource: legacyNodeSource{in.Manifest, in.Agent}}
	// The predecessor is the initial installation with no consumed grants.
	prior := upgradeCurrentResponder{catalog: catalog, issuer: in.Issuer, latest: in.Previous,
		scan: func(upgradeSnapshot, verifyUpgradeRecords) (upgradeConsumption, error) {
			return upgradeConsumption{}, nil
		}}
	reader := rollbackSnapshotSigner{prior: prior, scan: upgradeJournalScanner(data), observe: in.Observation.load, issuerPrefix: in.Prefix, rows: in.Rows,
		fetchIssuer: func(_ context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
			if node != in.Node || install != hash([]byte(in.Initial.Completion)) {
				t.Fatal("wrong issuer challenge scope")
			}
			journalOK(t, enc.Encode(promotionReaderMessage{Nonce: nonce}))
			var response promotionIssuerReply
			journalOK(t, dec.Decode(&response))
			return response.Head, response.Signature, nil
		}}
	digest, err := reader.recoverPromotion(t.Context(), pins, archive, in.Latest)
	if err != nil && err != ErrRecoveryRequired {
		t.Fatal("unexpected recovery error")
	}
	journalOK(t, enc.Encode(promotionReaderMessage{Done: true, Refused: err == ErrRecoveryRequired, Digest: digest}))
}

func testPromotionReaders(t *testing.T, data *os.File, signer rollbackSnapshotSigner, observation coldObservationPin, archive, pins, latest string) {
	t.Helper()
	catalog := signer.prior.catalog
	input := promotionReaderInput{
		Data: data.Name(), Archive: archive, Pins: pins, Previous: signer.prior.latest, Latest: latest, Observation: observation,
		Node: catalog.NodeID, Manifest: catalog.rollbackSource.manifest, Agent: catalog.rollbackSource.agent,
		Initial: catalog.Initial, Releases: catalog.Releases, Witness: catalog.Witness, Issuer: signer.prior.issuer,
		Prefix: signer.issuerPrefix, Rows: signer.rows,
	}
	exe, err := os.Executable()
	journalOK(t, err)
	// Keep the original descriptor for the subsequent signed replay, but
	// release its lock. Each child has to acquire its own lock by name.
	journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
	defer func() { journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB)) }()
	for _, name := range []string{"cold_recovery", "stale_observation", "stale_successor", "late_predecessor"} {
		t.Run(name, func(t *testing.T) {
			in := input
			wantChallenges := 0
			switch name {
			case "cold_recovery", "late_predecessor":
				wantChallenges = 2
			case "stale_observation":
				in.Observation.Digest = hash([]byte("other observation"))
			case "stale_successor":
				in.Latest = in.Previous
			}
			ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestRollbackPromotionReader$")
			cmd.Env = []string{promotionReaderEnv + "=1"}
			stdin, err := cmd.StdinPipe()
			journalOK(t, err)
			stdout, err := cmd.StdoutPipe()
			journalOK(t, err)
			journalOK(t, cmd.Start())
			defer func() {
				if cmd.ProcessState == nil {
					cancel()
					_ = cmd.Wait()
				}
			}()
			enc, dec := json.NewEncoder(stdin), json.NewDecoder(stdout)
			journalOK(t, enc.Encode(in))
			seen := map[[32]byte]bool{}
			for {
				var msg promotionReaderMessage
				journalOK(t, dec.Decode(&msg))
				if msg.Done {
					journalOK(t, stdin.Close())
					journalOK(t, cmd.Wait())
					if len(seen) != wantChallenges {
						t.Fatal("unexpected challenge count", len(seen))
					}
					if name == "cold_recovery" {
						if msg.Refused || msg.Digest != latest {
							t.Fatal("missing fresh recovery evidence", len(seen))
						}
					} else if !msg.Refused || msg.Digest != "" {
						t.Fatal("released uncertain promotion")
					}
					return
				}
				if seen[msg.Nonce] || msg.Nonce == [32]byte{} || len(seen) >= 2 {
					t.Fatal("unexpected issuer challenge")
				}
				seen[msg.Nonce] = true
				// The reader must still hold both locks during each live challenge.
				for _, root := range []string{in.Data, in.Pins} {
					dir, err := os.Open(root)
					journalOK(t, err)
					lockErr := unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB)
					journalOK(t, dir.Close())
					if lockErr != unix.EWOULDBLOCK {
						t.Fatal("missing recovery lock", lockErr)
					}
				}
				if name == "late_predecessor" && len(seen) == 2 {
					path := filepath.Join(in.Archive, in.Previous+".snapshot")
					raw, err := os.ReadFile(path)
					journalOK(t, err)
					journalOK(t, os.WriteFile(path+".new", raw, 0600))
					journalOK(t, os.Rename(path+".new", path))
				}
				head, sig, err := signer.fetchIssuer(ctx, in.Node, hash([]byte(in.Initial.Completion)), msg.Nonce)
				journalOK(t, err)
				journalOK(t, enc.Encode(promotionIssuerReply{head, sig}))
			}
		})
	}
}
