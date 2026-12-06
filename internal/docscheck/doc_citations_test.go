package docscheck

import (
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Line citations from every document other than the register. A citation is
// a whole backquoted code span `path.ext:SPECS` (SPECS: N, N-M or a comma
// list of them; an en dash also separates a range) naming a source or
// document type, followed by any comma-joined `:N` continuations. Because the
// path needs one of these extensions and must fill the span, IP:port pairs,
// URLs, times and ratios are not citations. A bare `:N` elsewhere in the
// prose is not checked: it does not say which file it continues.
//
// scripts/ci/doc_citations.py does the content check and re-maps stale
// citations through git history; this guard only keeps every citation
// pointing at a real file and inside it, on non-blank lines. A citation
// followed by "at `<commit>`" is pinned to that commit and not checked here,
// and so is every citation in a document holding
// "<!-- citations pinned at <commit> -->".

const docCitationExts = `md|go|py|sh|sql|yaml|yml|json|toml|txt|mjs|js|c|h|service|proto|rs`

var (
	docCitationRE = regexp.MustCompile("`([A-Za-z0-9_][A-Za-z0-9_./-]*\\.(?:" + docCitationExts + ")):(" +
		docSpecs + ")`((?:\\s*,\\s*`:" + docSpecs + "`)*)")
	docContinuationRE = regexp.MustCompile("`:(" + docSpecs + ")`")
	// docDirSpanRE matches a code span naming a repo directory, such as
	// `internal/machines/`; it hints where a bare file name lives.
	docDirSpanRE  = regexp.MustCompile("`([a-z][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_.-]+)+)/?`")
	docFileNameRE = regexp.MustCompile(`\.(?:` + docCitationExts + `)$`)
	// historicalDocRE matches the M5 lab runbooks, historical records since
	// the M5 lab track closed on 2026-12-06: like dated reports, their text
	// is not edited, so their citations are not checked.
	historicalDocRE = regexp.MustCompile(`^docs/runbooks/m5-[^/]*\.md$`)
	// pinnedRE follows a citation pinned to a commit ("`a.go:12` at
	// `3cadf7d1`"): it records that commit's line, so the working tree
	// cannot check it. scripts/ci/doc_citations.py checks it with git.
	pinnedRE = regexp.MustCompile("^ at `[0-9a-f]{7,40}`")
	// docPinnedRE marks a document that records the code at one commit: all
	// its citations are pinned to it.
	docPinnedRE = regexp.MustCompile(`<!-- citations pinned at [0-9a-f]{7,40} -->`)
)

const docSpecs = `\d+(?:[-–]\d+)?(?:,\d+(?:[-–]\d+)?)*`

// repoFiles indexes the repository's files by base name. It skips .git,
// node_modules and every private/ directory (evidence folders keep material
// there that must not be read).
type repoFiles map[string][]string

func indexRepoFiles(t *testing.T) repoFiles {
	t.Helper()
	idx := repoFiles{}
	err := filepath.WalkDir(repoRoot, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			switch e.Name() {
			case ".git", "node_modules", "private":
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(repoRoot, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		idx[path.Base(rel)] = append(idx[path.Base(rel)], rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return idx
}

// dirHint is a directory named at an offset of a document.
type dirHint struct {
	at  int
	dir string
}

// docDirHints returns the directory of every full-path citation and every
// directory code span in text, in order.
func docDirHints(text string) []dirHint {
	var hints []dirHint
	for _, m := range docCitationRE.FindAllStringSubmatchIndex(text, -1) {
		if d := path.Dir(text[m[2]:m[3]]); d != "." {
			hints = append(hints, dirHint{m[0], d})
		}
	}
	for _, m := range docDirSpanRE.FindAllStringSubmatchIndex(text, -1) {
		if d := text[m[2]:m[3]]; !docFileNameRE.MatchString(d) {
			hints = append(hints, dirHint{m[0], d})
		}
	}
	sort.SliceStable(hints, func(i, j int) bool { return hints[i].at < hints[j].at })
	return hints
}

// resolveDocCitation finds the repo file a citation at offset at of doc names:
// relative to the repository, to the document, to docs/ or to docs/security;
// else the one file whose path ends in /cited; else, when several do, the one
// in the directory of the nearest hint (those before the citation first).
// scripts/ci/doc_citations.py resolves the same way.
func resolveDocCitation(d doc, at int, cited string, hints []dirHint, exists func(string) bool, idx repoFiles) (string, bool) {
	for _, p := range []string{cited, path.Join(path.Dir(d.path), cited), path.Join("docs", cited), path.Join("docs/security", cited)} {
		if !strings.HasPrefix(p, "../") && exists(p) {
			return p, true
		}
	}
	var matches []string
	for _, f := range idx[path.Base(cited)] {
		if strings.HasSuffix(f, "/"+cited) {
			matches = append(matches, f)
		}
	}
	if len(matches) == 1 {
		return matches[0], true
	}
	i := sort.Search(len(hints), func(i int) bool { return hints[i].at >= at })
	var order []string
	for k := i - 1; k >= 0; k-- {
		order = append(order, hints[k].dir)
	}
	for k := i; k < len(hints); k++ {
		order = append(order, hints[k].dir)
	}
	for _, dir := range order {
		want := strings.TrimSuffix(dir, "/") + "/" + cited
		for _, f := range matches {
			if f == want {
				return f, true
			}
		}
	}
	return cited, false
}

// checkDocCitations returns one message per citation in docs that names no
// file, points past the end of its file or has a blank first or last line,
// and the number of citations seen.
func checkDocCitations(docs []doc, read func(string) (string, bool), idx repoFiles) (problems []string, n int) {
	files := map[string][]string{}
	load := func(p string) ([]string, bool) {
		if lines, ok := files[p]; ok {
			return lines, true
		}
		text, ok := read(p)
		if !ok {
			return nil, false
		}
		files[p] = strings.Split(strings.TrimSuffix(text, "\n"), "\n")
		return files[p], true
	}
	exists := func(p string) bool { _, ok := load(p); return ok }
	for _, d := range docs {
		if docPinnedRE.MatchString(d.text) {
			continue
		}
		hints := docDirHints(d.text)
		for _, m := range docCitationRE.FindAllStringSubmatchIndex(d.text, -1) {
			if pinnedRE.MatchString(d.text[m[1]:]) {
				continue
			}
			at := 1 + strings.Count(d.text[:m[0]], "\n")
			cited := d.text[m[2]:m[3]]
			specs := strings.Split(d.text[m[4]:m[5]], ",")
			for _, c := range docContinuationRE.FindAllStringSubmatch(d.text[m[6]:m[7]], -1) {
				specs = append(specs, strings.Split(c[1], ",")...)
			}
			resolved, ok := resolveDocCitation(d, m[0], cited, hints, exists, idx)
			var lines []string
			if ok {
				lines, _ = load(resolved)
			}
			for _, spec := range specs {
				n++
				where := fmt.Sprintf("%s:%d cites %s:%s", d.path, at, cited, spec)
				if !ok {
					problems = append(problems, where+": file does not exist (or the name is ambiguous: write the path)")
					continue
				}
				if why := checkRange(lines, strings.ReplaceAll(spec, "–", "-")); why != "" {
					problems = append(problems, where+": "+why)
				}
			}
		}
	}
	return problems, n
}

// citingDocs returns the documents TestDocCitations checks: README.md,
// SECURITY.md and docs/**/*.md except the register (TestRegisterCitations
// checks it), dated reports and the historical M5 runbooks.
func citingDocs(t *testing.T) []doc {
	t.Helper()
	var docs []doc
	for _, p := range []string{"README.md", "SECURITY.md"} {
		if text, ok := readRepoFile(p); ok {
			docs = append(docs, doc{p, text})
		}
	}
	for _, d := range scannedDocs(t) {
		if !historicalDocRE.MatchString(d.path) {
			docs = append(docs, d)
		}
	}
	return docs
}

// TestDocCitations checks every line citation outside the register.
func TestDocCitations(t *testing.T) {
	problems, n := checkDocCitations(citingDocs(t), readRepoFile, indexRepoFiles(t))
	// A floor that catches a change of citation format, not an exact count.
	if n < 2000 {
		t.Fatalf("found only %d citations outside the register; has the citation format changed?", n)
	}
	for _, p := range problems {
		t.Error(p + " — re-map the citation to the line holding the text it names (scripts/ci/doc_citations.py --fix)")
	}
}

func TestHistoricalDocsAreSkipped(t *testing.T) {
	for p, want := range map[string]bool{
		"docs/runbooks/m5-lab02-installed-transition.md": true,
		"docs/runbooks/m5-helper-pair-audit-rev-s5.md":   true,
		"docs/m5-node-renewal-crash.md":                  false,
		"docs/runbooks/m3-lab02-teardown.md":             false,
		"docs/runbooks/sub/m5-x.md":                      false,
	} {
		if got := historicalDocRE.MatchString(p); got != want {
			t.Errorf("historicalDocRE.MatchString(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestCheckDocCitations(t *testing.T) {
	files := map[string]string{
		"internal/a/plan.go":           "package a\n\nfunc Plan() {}\nfunc More() {}\n",
		"internal/b/plan.go":           "package b\n\nfunc Plan() {}\n",
		"internal/c/only.go":           "package c\n\nfunc Only() {}\n",
		"docs/design/near.md":          "# Near\n\ntext\n",
		"docs/security/threat.md":      "# T\nrow\n",
		"scripts/ci/tool.py":           "import os\n",
		"cmd/x/main.go":                "package main\n",
		"docs/runbooks/m5-a.md":        "x",
		"docs/reports/r-2026-11-30.md": "x",
	}
	idx := repoFiles{}
	for p := range files {
		idx[path.Base(p)] = append(idx[path.Base(p)], p)
	}
	read := func(p string) (string, bool) { s, ok := files[p]; return s, ok }
	text := strings.Join([]string{
		"ok `internal/c/only.go:3`, bare unique `only.go:1-3`, doc-relative `near.md:3`, docs/security `threat.md:2`",
		"list `internal/a/plan.go:3,4`, en dash `internal/a/plan.go:3–4`, wrapped `scripts/ci/tool.py:1`,",
		"  `:2`; a later bare `:9` is not checked",
		"bare ambiguous after a hint: `plan.go:4` (hint is internal/a)",
		"past `internal/c/only.go:4`, blank `internal/c/only.go:2`, bad `internal/c/only.go:3-1`",
		"missing `internal/c/gone.go:1`; pinned `internal/c/gone.go:9` at `3cadf7d1`; not citations: `127.0.0.1:18443`, `https://x.test:8443`, `12:30`, `3:1`, `1.1.1.1:53`, `fleet/X.json`, `a.go:12 x`",
		"",
		"`internal/b/` named here, so `plan.go:3` is internal/b's; `plan.go:4` past its end",
	}, "\n")
	other := strings.Join([]string{
		"no hint: `plan.go:3`",
	}, "\n")
	pinnedDoc := "<!-- citations pinned at 49a1a075 -->\n`internal/c/gone.go:1`"
	docs := []doc{{"docs/design/x.md", text}, {"docs/y.md", other}, {"docs/z.md", pinnedDoc}}
	problems, n := checkDocCitations(docs, read, idx)
	if n != 17 {
		t.Fatalf("saw %d citations, want 17", n)
	}
	want := []string{
		"docs/design/x.md:2 cites scripts/ci/tool.py:2: past the end of the file (1 lines)",
		"docs/design/x.md:5 cites internal/c/only.go:4: past the end of the file (3 lines)",
		"docs/design/x.md:5 cites internal/c/only.go:2: line 2 is blank",
		"docs/design/x.md:5 cites internal/c/only.go:3-1: invalid line range",
		"docs/design/x.md:6 cites internal/c/gone.go:1: file does not exist (or the name is ambiguous: write the path)",
		"docs/design/x.md:8 cites plan.go:4: past the end of the file (3 lines)",
		"docs/y.md:1 cites plan.go:3: file does not exist (or the name is ambiguous: write the path)",
	}
	if strings.Join(problems, "\n") != strings.Join(want, "\n") {
		t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(problems, "\n"), strings.Join(want, "\n"))
	}
}

// TestDocCitationsFailOnInjectedStaleCitation adds stale citations to a copy
// of a real document: past the end of a real file, onto a blank line, and an
// ambiguous bare file name with no hint.
func TestDocCitationsFailOnInjectedStaleCitation(t *testing.T) {
	const target = "docs/design/audit-log.md"
	text, ok := readRepoFile(target)
	if !ok {
		t.Fatalf("cannot read %s", target)
	}
	self, _ := readRepoFile("internal/docscheck/doc_citations_test.go")
	past := strings.Count(self, "\n") + 3
	injected := fmt.Sprintf("| injected | `internal/docscheck/doc_citations_test.go:%d`; `internal/docscheck/doc_citations_test.go:2` |\n", past)
	docs := []doc{{target, injected + "\n" + text}}
	problems, _ := checkDocCitations(docs, readRepoFile, indexRepoFiles(t))
	want := []string{
		fmt.Sprintf("%s:1 cites internal/docscheck/doc_citations_test.go:%d: past the end of the file", target, past),
		fmt.Sprintf("%s:1 cites internal/docscheck/doc_citations_test.go:2: line 2 is blank", target),
	}
	if len(problems) < len(want) {
		t.Fatalf("problems %q, want prefixes %q", problems, want)
	}
	for i, w := range want {
		if !strings.HasPrefix(problems[i], w) {
			t.Fatalf("problem %d = %q, want prefix %q", i, problems[i], w)
		}
	}
	// Only the injected line fails: the real document is clean.
	if len(problems) != len(want) {
		t.Fatalf("extra problems in %s: %q", target, problems[len(want):])
	}
}
