package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNetworkPreparationObservation(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "private-file")
	if err := os.WriteFile(file, []byte("private-data"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "private-link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(root, "private-missing")
	for _, tc := range []struct{ path, want string }{
		{missing, "absent"}, {root, "directory"}, {file, "unexpected_type"},
		{link, "unexpected_type"}, {filepath.Join(file, "private-child"), "unavailable"},
	} {
		var out bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&out, nil))
		if err := reportNetworkPreparation(nil, tc.path, logger); err != nil {
			t.Fatal(err)
		}
		var result map[string]string
		if err := json.Unmarshal(out.Bytes(), &result); err != nil || result["msg"] != "network preparation complete" ||
			result["netns_path_state"] != tc.want || strings.Contains(out.String(), "private") {
			t.Fatalf("want %s, got %s", tc.want, &out)
		}
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("observation changed missing path", err)
	}
	var out bytes.Buffer
	failed := errors.New("private failure")
	if err := reportNetworkPreparation(failed, missing, slog.New(slog.NewTextHandler(&out, nil))); err != failed || out.Len() != 0 {
		t.Fatalf("failed preparation returned %v with output %q", err, out.String())
	}
}
