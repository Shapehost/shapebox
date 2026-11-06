package main

import (
	"bytes"
	"testing"
)

func TestBootstrapRejectsInvalidFlags(t *testing.T) {
	for _, args := range [][]string{
		{}, {"unknown"}, {"bootstrap", "--renew-expired"},
		{"bootstrap", "--config", "/missing", "--token-file", "/missing", "--ttl", "0s"},
		{"bootstrap", "--config", "/missing", "--token-file", "/missing", "--ttl", "2h"},
		{"bootstrap", "--config", "/missing", "--token-file", "/missing", "--renew-expired=invalid"},
	} {
		var out bytes.Buffer
		if err := run(args, &out); err == nil {
			t.Fatalf("accepted %v", args)
		}
		if out.Len() != 0 {
			t.Fatal("failed CLI printed output")
		}
	}
}
