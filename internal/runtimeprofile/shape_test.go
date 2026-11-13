package runtimeprofile

import "testing"

func TestShapeIdentityAndBounds(t *testing.T) {
	s := Legacy()
	if !s.Valid() || len(s.SHA256()) != 64 || s.MemoryBudgetMiB() != 768 || s.DiskBudgetMiB() != 768 {
		t.Fatal(s)
	}
	other := s
	other.MemoryMiB = 1024
	if !other.Valid() || other.SHA256() == s.SHA256() {
		t.Fatal("candidate identity")
	}
	other.PidsMax = 0
	if other.Valid() || other.SHA256() != "" {
		t.Fatal("invalid accepted")
	}
}
