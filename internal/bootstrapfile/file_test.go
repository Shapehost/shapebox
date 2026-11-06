package bootstrapfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExclusiveCreationAndRetry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	first, err := Prepare(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Prepare(path)
	if err != nil || first != second {
		t.Fatal("retry changed token", err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("unsafe mode", err)
	}
}
func TestRefuseMalformedExisting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Prepare(path); err == nil {
		t.Fatal("accepted partial token")
	}
	if b, _ := os.ReadFile(path); string(b) != "partial" {
		t.Fatal("overwrote existing file")
	}
}
