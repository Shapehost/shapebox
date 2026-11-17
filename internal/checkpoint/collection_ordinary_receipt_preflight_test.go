package checkpoint

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOrdinaryReceiptStageRefusesSurvivingPayload(t *testing.T) {
	for _, intent := range []bool{false, true} {
		for _, kind := range []string{"empty", "malformed", "symlink", "hardlink", "fifo", "valid-but-premature"} {
			t.Run(kind+map[bool]string{false: "/without-intent", true: "/with-intent"}[intent], func(t *testing.T) {
				s, root, m, a := ordinaryTerminalCollectionFixture(t)
				defer s.Close()
				if intent {
					_, err := s.collectOrdinaryTerminal(context.Background(), m.CheckpointID, m.SHA256(), a, func(stage string) error {
						if stage == "intent-durable" {
							return ErrRecoveryRequired
						}
						return nil
					})
					if err == nil {
						t.Fatal("intent boundary not reached")
					}
				}
				original := map[string][]byte{}
				for _, name := range collectionNames {
					raw, err := os.ReadFile(filepath.Join(root, m.CheckpointID, name))
					if err != nil {
						t.Fatal(err)
					}
					original[name] = raw
				}
				ownerPath := filepath.Join(root, m.CheckpointID+".ownership.json")
				ownerRaw, err := os.ReadFile(ownerPath)
				if err != nil {
					t.Fatal(err)
				}
				stage := OrdinaryTerminalPublicationStages(m.CheckpointID, a)[1]
				path := filepath.Join(root, stage)
				switch kind {
				case "symlink":
					err = os.Symlink(ownerPath, path)
				case "hardlink":
					err = os.Link(ownerPath, path)
				case "fifo":
					err = unix.Mkfifo(path, 0600)
				default:
					var raw []byte
					if kind == "malformed" {
						raw = []byte("foreign")
					}
					if kind == "valid-but-premature" {
						var owner Ownership
						if json.Unmarshal(ownerRaw, &owner) != nil {
							t.Fatal("owner")
						}
						r := OrdinaryTerminalCollectionReceipt{Version: 1, Manifest: m, Ownership: owner, Authority: a, CollectedAt: time.Now().UTC()}
						if !r.Valid() {
							t.Fatal("invalid positive receipt fixture")
						}
						raw, err = json.Marshal(r)
						if err != nil {
							t.Fatal(err)
						}
					}
					err = os.WriteFile(path, raw, 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
				stageInfo, err := os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
				if err = s.ValidateOrdinaryTerminalPublicationStage(context.Background(), m.CheckpointID, a, stage); err == nil {
					t.Fatal("inventory accepted premature stage")
				}
				if _, err = s.CollectOrdinaryTerminal(context.Background(), m.CheckpointID, m.SHA256(), a); err == nil {
					t.Fatal("collection accepted premature stage")
				}
				after, err := os.Lstat(path)
				if err != nil || !os.SameFile(stageInfo, after) {
					t.Fatal("stage replaced", err)
				}
				for name, want := range original {
					got, err := os.ReadFile(filepath.Join(root, m.CheckpointID, name))
					if err != nil || !bytes.Equal(want, got) {
						t.Fatal("payload changed before refusal", name, err)
					}
				}
				got, err := os.ReadFile(ownerPath)
				if err != nil || !bytes.Equal(ownerRaw, got) {
					t.Fatal("owner changed", err)
				}
				if !intent {
					if _, err = os.Lstat(filepath.Join(root, m.CheckpointID+".ordinary-collection-intent.json")); !os.IsNotExist(err) {
						t.Fatal("new intent published", err)
					}
				}
			})
		}
	}
}
