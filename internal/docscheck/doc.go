// Package docscheck holds cheap consistency tests for repository documents.
// It has no runtime code; run it with `go test ./internal/docscheck`.
//
// TestRegisterCitations checks that every backquoted line citation
// (`path/to/file.ext:N`, `:N-M` or a bare `:N` continuation) in
// docs/security/findings-register.md names a file that exists in the repo
// and points inside it, starting and ending on a non-blank line. This covers
// the threat model, the implementation tracker, runbooks, reports and source
// files. It does not compare the cited text with the row: when a target file
// shifts, re-map each citation by content, not by line offset.
package docscheck
