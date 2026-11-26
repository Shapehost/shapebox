package config

import "testing"

// Scratch probe for the PR #697 review: CI must fail on a failing unit test.
func TestCIProbeUnitFailure(t *testing.T) { t.Fatal("ci probe: deliberate unit failure") }
