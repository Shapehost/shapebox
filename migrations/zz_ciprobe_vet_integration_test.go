//go:build integration

package migrations

import "fmt"

// Scratch probe for the PR #697 review: go vet -tags integration must fail.
func ciProbeVet() string { return fmt.Sprintf("%d", "not a number") }
