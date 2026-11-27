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
//
// TestRegisterCounters recounts every finding row of the register (status,
// group from the ID prefix, severity, category and the "· review" marker)
// and checks each hand-kept counter against the rows: the Summary Severity,
// Status and Category lines, every group row and the Total row, each
// section's "N findings." line and the found-by-review fixed and open counts
// in Summary and "Findings fixed during review". Parallel PRs that make the
// same counter edit merge cleanly and undercount; this catches it. A literal
// | in a row, even inside a code span, must be written \| as in GFM.
package docscheck
