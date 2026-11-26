// Package docscheck holds cheap consistency tests for repository documents.
// It has no runtime code; run it with `go test ./internal/docscheck`.
//
// TestRegisterThreatModelCitations checks that every line citation from
// docs/security/findings-register.md into docs/security/threat-model.md
// points inside the file and at a non-blank line.
package docscheck
