//go:build linux

package hostruntime

import (
	"context"
	"strings"
	"testing"
)

func TestTransitionAmbiguousLookupRequiresCommittedOwnership(t *testing.T) {
	f, c, public := transitionAmbiguousFixture(t)
	e := prepareTransitionAmbiguousFixture(t, f, c, public)
	if _, err := f.executeTransitionAmbiguous(context.Background(), e, func(point string) error {
		if point == "receipt_published" {
			return ErrRecoveryRequired
		}
		return nil
	}); err == nil {
		t.Fatal("receipt interruption not injected")
	}
	if _, found, err := f.LookupTransitionAmbiguous(context.Background(), c); err != nil || found {
		t.Fatal("uncommitted receipt reported complete", found, err)
	}
	e = prepareTransitionAmbiguousFixture(t, f, c, public)
	result, err := f.ExecuteTransitionAmbiguous(context.Background(), e)
	if err != nil {
		t.Fatal(err)
	}
	got, found, err := f.LookupTransitionAmbiguous(context.Background(), c)
	if err != nil || !found || got.SHA256() != result.SHA256() {
		t.Fatal("exact lookup", found, err)
	}
	other := c
	other.OperationID = strings.Repeat("f", 32)
	if _, found, err = f.LookupTransitionAmbiguous(context.Background(), other); err == nil || found {
		t.Fatal("substituted lookup accepted")
	}
}
