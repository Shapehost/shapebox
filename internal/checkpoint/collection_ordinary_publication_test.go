package checkpoint

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

type ordinaryPublicationCrashFixture struct {
	Root      string
	Manifest  Manifest
	Authority OrdinaryTerminalCollectionAuthority
	Stage     string
}

func TestOrdinaryTerminalPublicationProcessDeath(t *testing.T) {
	if path := os.Getenv("SHAPEBOX_ORDINARY_PUBLICATION_CRASH"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var fixture ordinaryPublicationCrashFixture
		if json.Unmarshal(raw, &fixture) != nil {
			t.Fatal("fixture")
		}
		s, err := Open(fixture.Root, testOwner())
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.collectOrdinaryTerminal(context.Background(), fixture.Manifest.CheckpointID, fixture.Manifest.SHA256(), fixture.Authority, func(stage string) error {
			if stage == fixture.Stage {
				os.Exit(42)
			}
			return nil
		})
		t.Fatal("crash boundary missed", err)
	}
	for _, kind := range []string{"intent", "receipt"} {
		for _, point := range []string{"opened", "partial", "written", "synced", "renamed", "directory-synced"} {
			t.Run(kind+"/"+point, func(t *testing.T) {
				s, root, m, a := ordinaryTerminalCollectionFixture(t)
				owner := filepath.Join(root, m.CheckpointID+".ownership.json")
				before, err := os.ReadFile(owner)
				if err != nil {
					t.Fatal(err)
				}
				s.Close()
				fixture := ordinaryPublicationCrashFixture{root, m, a, "publish-" + kind + "-" + point}
				raw, _ := json.Marshal(fixture)
				path := filepath.Join(t.TempDir(), "fixture.json")
				if err = os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
				child := exec.Command(os.Args[0], "-test.run=^TestOrdinaryTerminalPublicationProcessDeath$", "-test.count=1")
				child.Env = append(os.Environ(), "SHAPEBOX_ORDINARY_PUBLICATION_CRASH="+path)
				output, err := child.CombinedOutput()
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 42 {
					t.Fatalf("child: %v %s", err, output)
				}
				var prior OrdinaryTerminalCollectionReceipt
				if kind == "receipt" && (point == "written" || point == "synced") {
					b, err := os.ReadFile(filepath.Join(root, OrdinaryTerminalPublicationStages(m.CheckpointID, a)[1]))
					if err != nil || json.Unmarshal(b, &prior) != nil || !prior.Valid() {
						t.Fatal("staged receipt", err)
					}
				}
				s, err = Open(root, testOwner())
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				got, err := s.CollectOrdinaryTerminal(context.Background(), m.CheckpointID, m.SHA256(), a)
				if err != nil || !got.Valid() {
					t.Fatal("repair", err)
				}
				if prior.Valid() && prior.CollectedAt != got.CollectedAt {
					t.Fatal("complete staged history changed")
				}
				after, err := os.ReadFile(owner)
				if err != nil || !bytes.Equal(before, after) {
					t.Fatal("owner changed", err)
				}
				for _, name := range OrdinaryTerminalPublicationStages(m.CheckpointID, a) {
					if _, err = os.Lstat(filepath.Join(root, name)); !os.IsNotExist(err) {
						t.Fatal("stage survived", err)
					}
				}
				receipt, err := os.ReadFile(filepath.Join(root, m.CheckpointID+".ordinary-collected.json"))
				if err != nil {
					t.Fatal(err)
				}
				if _, err = s.CollectOrdinaryTerminal(context.Background(), m.CheckpointID, m.SHA256(), a); err != nil {
					t.Fatal(err)
				}
				again, _ := os.ReadFile(filepath.Join(root, m.CheckpointID+".ordinary-collected.json"))
				if !bytes.Equal(receipt, again) {
					t.Fatal("published history changed")
				}
			})
		}
	}
}

func TestOrdinaryTerminalPublicationRefusesForeignScratch(t *testing.T) {
	for _, mode := range []string{"bytes", "symlink", "hardlink", "fifo", "foreign-authority"} {
		t.Run(mode, func(t *testing.T) {
			s, root, m, a := ordinaryTerminalCollectionFixture(t)
			defer s.Close()
			name := OrdinaryTerminalPublicationStages(m.CheckpointID, a)[0]
			if mode == "foreign-authority" {
				foreign := a
				foreign.RecoverySHA256 = foreign.DisposalSHA256
				name = OrdinaryTerminalPublicationStages(m.CheckpointID, foreign)[0]
			}
			path := filepath.Join(root, name)
			switch mode {
			case "fifo":
				if err := unix.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(m.CheckpointID+".ownership.json", path); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(filepath.Join(root, m.CheckpointID+".ownership.json"), path); err != nil {
					t.Fatal(err)
				}
			default:
				if err := os.WriteFile(path, []byte("foreign"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.CollectOrdinaryTerminal(context.Background(), m.CheckpointID, m.SHA256(), a); err == nil {
				t.Fatal("foreign scratch accepted")
			}
			if _, err := os.Lstat(path); err != nil {
				t.Fatal("foreign scratch removed", err)
			}
			if _, err := os.Stat(filepath.Join(root, m.CheckpointID, MemoryFileName)); err != nil {
				t.Fatal("payload removed", err)
			}
		})
	}
}
