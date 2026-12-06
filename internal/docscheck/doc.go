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
// TestDocRegisterCitations checks citations into the register from every
// other document under docs/, except dated reports (docs/reports/*-DATE.md,
// which keep their historical citations). Each `findings-register.md:N` or
// `:N-M` must point inside the register and not start or end on a blank
// line. For a single-line citation, if its table row or prose sentence names
// register row IDs (SEC-01, CKP-114, D-06; in text, link text or a #sec-01
// anchor), one of them must be the ID the cited row defines (or, on a line
// that is not a finding or decision row, appear anywhere on it); a row that
// only links to the ID does not count. Register rows are added above old
// ones all the time, and this catches a citation that shifted onto a
// neighbouring row. Register citations in any other form are reported.
//
// TestDocCitations checks every line citation outside the register: in
// README.md, SECURITY.md and docs/**/*.md, except dated reports and the
// historical M5 runbooks (docs/runbooks/m5-*.md). A citation is a whole code
// span `path.ext:N` (or `:N-M`, or a comma list) with a source or document
// extension, so IP:port pairs, URLs and times are not citations. It must name
// a file that exists and point inside it, starting and ending on a non-blank
// line. A bare or partial file name must end exactly one file path: an
// ambiguous one (`reboot_retirement.go`) is refused, never guessed. A
// citation followed by "at `<commit>`" (which may wrap), or in a document
// holding
// "<!-- citations pinned at <commit> -->", records that commit's line and is
// not checked here. scripts/ci/doc_citations.py checks what the cited lines
// say and re-maps moved citations through git history (--fix).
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
