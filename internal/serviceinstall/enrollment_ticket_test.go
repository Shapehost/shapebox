package serviceinstall

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

func TestEnrollmentTicketWriteConsumesSecretBuffer(t *testing.T) {
	for _, tc := range []struct {
		name             string
		secret, occupied bool
	}{
		{"ticket", true, false},
		{"existing-ticket", true, true},
		{"ordinary-input", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "input")
			if tc.occupied {
				if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			const input = "synthetic-input"
			data := []byte(input)
			f := inputFile{path: path, data: data, mode: 0600, ticket: tc.secret}
			err := f.write()
			if (tc.occupied && !os.IsExist(err)) || (!tc.occupied && err != nil) {
				t.Fatal("unexpected exclusive write result", err)
			}
			if tc.secret && !bytes.Equal(data, make([]byte, len(data))) {
				t.Fatal("private buffer retained after write")
			}
			if !tc.secret && string(data) != input {
				t.Fatal("ordinary input changed")
			}
			want := input
			if tc.occupied {
				want = "existing"
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != want {
				t.Fatal("destination unexpectedly changed", err)
			}
		})
	}
}

func TestEnrollmentTicketRestartContract(t *testing.T) {
	p := fixturePlan()
	path := configRoot + "/ticket"
	if !strings.Contains(p.NodeUnit, "\nLoadCredential=ticket:"+path+"\n") || !strings.Contains(p.NodeUnit, " run --ensure-enrolled ") {
		t.Fatal("review credential retirement before changing service startup")
	}
	var nc nodeclient.Config
	if err := json.Unmarshal(installedNodeConfig(p, nodeclient.Config{TicketFile: "/etc/shapebox-input/ticket"}), &nc); err != nil || nc.TicketFile != "/run/credentials/shapebox-node.service/ticket" {
		t.Fatal("installed node credential path mismatch", err)
	}
	r := record{Path: path, Mode: 0600}
	if !expectedInstalledFiles(p)[path] || validateFileRecord(p, r) != nil {
		t.Fatal("receipt lost the root-private ticket record")
	}
	r.SHA256 = strings.Repeat("a", 64)
	if validateFileRecord(p, r) == nil {
		t.Fatal("receipt accepted a private ticket digest")
	}
}
