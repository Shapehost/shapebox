package auth

import (
	"errors"
	"strings"
	"testing"
)

func TestAdminInventoryInvalidCursor(t *testing.T) {
	for _, after := range []string{" ", strings.Repeat("a", 31), strings.Repeat("a", 33), strings.Repeat("A", 32), strings.Repeat("g", 32)} {
		if _, err := new(Service).AdminInventoryPage(t.Context(), "", "users", "", after); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("cursor %q: %v", after, err)
		}
	}
}
