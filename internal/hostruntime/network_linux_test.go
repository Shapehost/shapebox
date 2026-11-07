//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestUncertainNetworkCreationRetainsProtection(t *testing.T) {
	for _, kind := range []string{"link", "table"} {
		t.Run(kind, func(t *testing.T) {
			n := &smokeNetwork{outer: "aco123", inner: "aci123", table: "acsm_123", tableOwned: true, linkUncertain: kind == "link", tableUncertain: kind == "table"}
			n.executor = func(_ context.Context, _, binary string, args ...string) ([]byte, error) {
				if strings.Contains(strings.Join(args, " "), "delete") || strings.Contains(strings.Join(args, " "), " del ") {
					t.Fatal("deleted uncertain resource")
				}
				if kind == "link" {
					return []byte(`[{"ifname":"aco123"}]`), nil
				}
				return []byte(`{"nftables":[{"table":{"name":"acsm_123"}}]}`), nil
			}
			if n.cleanup(context.Background()) == nil {
				t.Fatal("claimed cleanup despite ambiguous creation")
			}
		})
	}
}
func TestFailedNetworkCreationRequiresObservedAbsence(t *testing.T) {
	n := &smokeNetwork{linkUncertain: true, tableUncertain: true}
	n.executor = func(_ context.Context, _, binary string, args ...string) ([]byte, error) {
		if binary == "/usr/sbin/ip" {
			return []byte(`[]`), nil
		}
		return []byte(`{"nftables":[]}`), nil
	}
	if e := n.cleanup(context.Background()); e != nil {
		t.Fatal(e)
	}
	n.linkUncertain = true
	n.executor = func(context.Context, string, string, ...string) ([]byte, error) {
		return nil, errors.New("observation unavailable")
	}
	if n.cleanup(context.Background()) == nil {
		t.Fatal("ignored failed absence observation")
	}
}
