package docscheck

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Citations into the findings register from other documents. Rows are added
// to the register all the time, so a `findings-register.md:N` written
// elsewhere shifts onto a neighbouring row without landing on a blank line.
// checkRegisterRefs therefore also checks that the row the citation names is
// on the cited line.

var (
	// registerRowRE matches a register row that defines an ID: a finding
	// row (`| <a name="sec-01"></a>**SEC-01** |`) or a numbered decision
	// row (`| D-06 |`).
	registerRowRE = regexp.MustCompile(`^\| *(?:<a name="[^"]*"></a>\*\*([A-Z]+-\d+)\*\*|(D-\d+) *\|)`)
	// rowIDRE matches an ID-shaped token. Only tokens that the register
	// defines count, so tracker items (M7-06) and other IDs are ignored.
	rowIDRE = regexp.MustCompile(`\b[A-Z]{1,5}-\d+\b`)
	// rowAnchorRE matches a link to a register anchor such as
	// `findings-register.md#ops-02` or `(#sec-01)`.
	rowAnchorRE = regexp.MustCompile(`#([a-z]{1,5}-\d+)\b`)
	// anyRegisterRefRE finds every register line reference, so that a form
	// citationRE does not parse (no backquotes, a #L anchor) is reported
	// instead of skipped.
	anyRegisterRefRE = regexp.MustCompile(`findings-register\.md(?::\d|#L\d)`)
	// datedReportRE matches dated reports. They record what was true on
	// their date and keep their original citations.
	datedReportRE = regexp.MustCompile(`^docs/reports/(?:.*/)?[^/]*-\d{4}-\d{2}-\d{2}\.md$`)
	// blockStartRE matches a line that starts a new Markdown block: a list
	// item, heading, table row or code fence.
	blockStartRE = regexp.MustCompile("^\\s*(?:(?:[-*+]|\\d+[.)])\\s|#{1,6}\\s|\\||```)")
	// singleLineBlockRE matches a heading, table row or code fence: a line
	// that never continues into the next one.
	singleLineBlockRE = regexp.MustCompile("^\\s*(?:#{1,6}\\s|\\||```)")
	// sentenceEndRE matches the end of a sentence, with any closing
	// punctuation or emphasis, and the space after it. Paths such as
	// `findings-register.md:12` have no space after the dot.
	sentenceEndRE = regexp.MustCompile(`[.!?]["')\]*_]*\s`)
)

// doc is one Markdown document, by repo-relative path.
type doc struct {
	path, text string
}

// registerIDs returns the set of row IDs the register defines.
func registerIDs(register []string) map[string]bool {
	ids := map[string]bool{}
	for _, l := range register {
		if m := registerRowRE.FindStringSubmatch(l); m != nil {
			ids[m[1]+m[2]] = true
		}
	}
	return ids
}

// rowIDs returns the IDs in s, from tokens and from anchor links, in order of
// first appearance. With known set, only IDs in known are returned.
func rowIDs(s string, known map[string]bool) []string {
	var ids []string
	seen := map[string]bool{}
	add := func(id string) {
		if !seen[id] && (known == nil || known[id]) {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	for _, id := range rowIDRE.FindAllString(s, -1) {
		add(id)
	}
	for _, m := range rowAnchorRE.FindAllStringSubmatch(s, -1) {
		add(strings.ToUpper(m[1]))
	}
	return ids
}

// citationContext returns the text whose row IDs a citation at byte col of
// lines[i] must match: the whole row for a table row, otherwise the sentence
// that holds the citation, which may wrap over several lines of a paragraph
// or list item. An ID in another sentence on the same line does not count.
func citationContext(lines []string, i, col int) string {
	if strings.HasPrefix(strings.TrimSpace(lines[i]), "|") {
		return lines[i]
	}
	// Walk up to the paragraph or list item start: stop below a blank line
	// or a heading, table row or fence, and at a line that starts a block.
	a := i
	for a > 0 && strings.TrimSpace(lines[a-1]) != "" && !blockStartRE.MatchString(lines[a]) && !singleLineBlockRE.MatchString(lines[a-1]) {
		a--
	}
	b := i
	for b+1 < len(lines) && strings.TrimSpace(lines[b+1]) != "" && !blockStartRE.MatchString(lines[b+1]) {
		b++
	}
	para := strings.Join(lines[a:b+1], "\n")
	off := col
	for _, l := range lines[a:i] {
		off += len(l) + 1
	}
	start, end := 0, len(para)
	for _, m := range sentenceEndRE.FindAllStringIndex(para, -1) {
		if m[1] <= off {
			start = m[1]
		} else if m[0] >= off {
			end = m[1]
			break
		}
	}
	return para[start:end]
}

// resolvesToRegister reports whether a path cited from the document at from
// names the register: repo-relative, relative to the citing document, or
// bare, as in the register's own citations.
func resolvesToRegister(from, cited string) bool {
	for _, p := range []string{path.Clean(cited), path.Join(path.Dir(from), cited), path.Join("docs/security", cited)} {
		if p == registerPath {
			return true
		}
	}
	return false
}

// checkRegisterRefs checks every `findings-register.md:N` and `:N-M` citation
// (with any bare `:N` continuations) in docs. Each cited line or range must
// exist and must not start or end on a blank line. For a single-line
// citation, when the citation's table row or sentence names register row IDs
// (SEC-01, CKP-114, D-06, in text, link text or a #sec-01 anchor), one of them
// must be the ID the cited register row defines; a cited line that is not a
// finding or decision row must hold one of them anywhere. Ranges and citations
// with no ID nearby only get the line checks. It returns one message per
// problem and the number of register citations seen.
func checkRegisterRefs(register string, docs []doc) (problems []string, n int) {
	reg := strings.Split(strings.TrimSuffix(register, "\n"), "\n")
	known := registerIDs(reg)
	for _, d := range docs {
		lines := strings.Split(d.text, "\n")
		lineAt := func(off int) (int, int) {
			i := strings.Count(d.text[:off], "\n")
			return i, off - (strings.LastIndexByte(d.text[:off], '\n') + 1)
		}
		var parsed [][2]int
		for _, m := range citationRE.FindAllStringSubmatchIndex(d.text, -1) {
			cited := d.text[m[2]:m[3]]
			if path.Base(cited) != "findings-register.md" {
				continue
			}
			parsed = append(parsed, [2]int{m[0], m[1]})
			i, col := lineAt(m[0])
			at := fmt.Sprintf("%s:%d", d.path, i+1)
			if !resolvesToRegister(d.path, cited) {
				problems = append(problems, fmt.Sprintf("%s cites %s: not the findings register; cite it as `%s:N`", at, cited, registerPath))
				continue
			}
			specs := []string{d.text[m[4]:m[5]]}
			for _, c := range continuationRE.FindAllStringSubmatch(d.text[m[6]:m[7]], -1) {
				specs = append(specs, c[1])
			}
			want := rowIDs(citationContext(lines, i, col), known)
			for _, spec := range specs {
				n++
				where := fmt.Sprintf("%s cites %s:%s", at, cited, spec)
				if why := checkRange(reg, spec); why != "" {
					problems = append(problems, where+": "+why)
					continue
				}
				first, last := parseRange(spec)
				if first != last || len(want) == 0 {
					continue
				}
				target := reg[first-1]
				// On a finding or decision row only the ID the row defines
				// counts: neighbouring rows often link each other, so an ID
				// anywhere on the line would let a shifted citation pass.
				// Other lines (summaries, prose) match any ID on them.
				onLine := map[string]bool{}
				if def := registerRowRE.FindStringSubmatch(target); def != nil {
					onLine[def[1]+def[2]] = true
				} else {
					for _, id := range rowIDs(target, nil) {
						onLine[id] = true
					}
				}
				matched := false
				for _, id := range want {
					matched = matched || onLine[id]
				}
				if matched {
					continue
				}
				expected := want[0]
				if len(want) > 1 {
					expected = "one of " + strings.Join(want, ", ")
				}
				found := "no row ID"
				if def := registerRowRE.FindStringSubmatch(target); def != nil {
					found = "row " + def[1] + def[2]
				} else if ids := rowIDs(target, known); len(ids) > 0 {
					found = strings.Join(ids, ", ")
				}
				text := []rune(strings.TrimSpace(target))
				if len(text) > 60 {
					text = append(text[:60], '…')
				}
				problems = append(problems, fmt.Sprintf("%s: expected %s on register line %d, found %s (%q)", where, expected, first, found, string(text)))
			}
		}
		for _, m := range anyRegisterRefRE.FindAllStringIndex(d.text, -1) {
			covered := false
			for _, p := range parsed {
				covered = covered || (p[0] <= m[0] && m[1] <= p[1])
			}
			if !covered {
				i, _ := lineAt(m[0])
				problems = append(problems, fmt.Sprintf("%s:%d: unrecognized register citation %q; write it as `%s:N` in backquotes", d.path, i+1, d.text[m[0]:m[1]], registerPath))
			}
		}
	}
	return problems, n
}

// scannedDocs returns docs/**/*.md in lexical order, without the register and
// the dated reports. It never descends into a private/ directory: evidence
// folders keep material there that must not be read.
func scannedDocs(t *testing.T) []doc {
	t.Helper()
	var docs []doc
	root := filepath.Join(repoRoot, "docs")
	err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			if e.Name() == "private" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(repoRoot, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !strings.HasSuffix(rel, ".md") || rel == registerPath || datedReportRE.MatchString(rel) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		docs = append(docs, doc{rel, string(b)})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return docs
}

// TestDocRegisterCitations checks citations into the findings register from
// every other document under docs/, except dated reports.
func TestDocRegisterCitations(t *testing.T) {
	register, ok := readRepoFile(registerPath)
	if !ok {
		t.Fatalf("cannot read %s", registerPath)
	}
	problems, n := checkRegisterRefs(register, scannedDocs(t))
	// A floor that catches a change of citation format, not an exact count:
	// a format this parser no longer reads drops it to about zero. Anchor
	// links (`findings-register.md#sec-01`) are the preferred form for a
	// finding row, so few line citations remain.
	if n < 5 {
		t.Fatalf("found only %d register citations in docs/; has the citation format changed?", n)
	}
	for _, p := range problems {
		t.Error(p + " — re-point the citation to the register line holding the row it names")
	}
}

func TestDatedReportsAreSkipped(t *testing.T) {
	for p, want := range map[string]bool{
		"docs/reports/m1-exit-gate-audit-2026-11-30.md":   true,
		"docs/reports/sub/x-2026-11-30.md":                true,
		"docs/reports/evidence/m5-preview-idle/README.md": false,
		"docs/reports/m1-exit-gate-audit.md":              false,
		"docs/design/notes-2026-11-30.md":                 false,
	} {
		if got := datedReportRE.MatchString(p); got != want {
			t.Errorf("datedReportRE.MatchString(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestCheckRegisterRefs(t *testing.T) {
	// Lines: 1 heading, 2 blank, 3 SEC-01, 4 SEC-02 (links SEC-10), 5 table
	// separator, 6 D-06 (links OPS-14), 7 OPS-14, 8 summary (names SEC-01),
	// 9 SEC-10, 10 blank.
	register := strings.Join([]string{
		"# Register",
		"",
		`| <a name="sec-01"></a>**SEC-01** | review not done |`,
		`| <a name="sec-02"></a>**SEC-02** | see [SEC-10](#sec-10) |`,
		"|---|---|",
		"| D-06 | Capacity limits | [OPS-14](#ops-14) |",
		`| <a name="ops-14"></a>**OPS-14** | no retention |`,
		"39 findings; SEC-01 is the oldest.",
		`| <a name="sec-10"></a>**SEC-10** | later row |`,
		"",
	}, "\n") + "\n"
	const r = "docs/security/findings-register.md"
	for _, tc := range []struct {
		name, text string
		want       []string // problems, with the doc path and line prefixed
	}{
		{name: "table row ID", text: "| F1 | SEC-01 is open | `" + r + ":3` |"},
		{name: "ID in link text and anchor", text: "Blocker 1 is [SEC-01](findings-register.md#sec-01), \"review\" (`" + r + ":3`)."},
		{name: "anchor only", text: "It stays open ([register](../security/findings-register.md#ops-14),\n`" + r + ":7`)."},
		{name: "multi-ID line, one matches", text: "SEC-01 and OPS-14 (`" + r + ":7`)."},
		{name: "multi-ID table row, one matches", text: "| F18 | D-06 and SEC-02 | `" + r + ":6`, `docs/x.md:1` |"},
		{name: "ID in another sentence ignored", text: "SEC-02 is fixed. The decision row (`" + r + ":6`) is open."},
		{name: "wrapped sentence", text: "Intro line.\nOPS-14 has no retention\n(`" + r + ":7`). SEC-01 is next."},
		{name: "list items are separate", text: "- SEC-02 is fixed\n- The table (`" + r + ":6`) is open"},
		{name: "unknown IDs ignored", text: "M7-06, CKP-999 and F12 (`" + r + ":8`)."},
		{name: "no ID, line only", text: "The summary (`" + r + ":8`) counts 39."},
		{name: "range skips the ID check", text: "SEC-01 to SEC-02 (`" + r + ":3-4`)."},
		{name: "ID anywhere on a line that is not a row", text: "SEC-01 is counted (`" + r + ":8`)."},
		{name: "relative and bare paths", text: "SEC-01 (`../security/findings-register.md:3`, `findings-register.md:3`)."},
		{name: "other files ignored", text: "SEC-01 (`docs/security/threat-model.md:9`, `:12`)."},
		{
			name: "wrong row in table",
			text: "| F12 | OPS-14 | `" + r + ":4`, `docs/x.md:1` |",
			want: []string{`:1 cites ` + r + `:4: expected OPS-14 on register line 4, found row SEC-02 ("| <a name=\"sec-02\"></a>**SEC-02** | see [SEC-10](#sec-10) |")`},
		},
		{
			name: "prefix is not a match",
			text: "SEC-01 (`" + r + ":9`).",
			want: []string{`:1 cites ` + r + `:9: expected SEC-01 on register line 9, found row SEC-10 ("| <a name=\"sec-10\"></a>**SEC-10** | later row |")`},
		},
		{
			name: "a row that only links the ID",
			text: "SEC-10 (`" + r + ":4`). OPS-14 (`" + r + ":6`).",
			want: []string{
				`:1 cites ` + r + `:4: expected SEC-10 on register line 4, found row SEC-02 ("| <a name=\"sec-02\"></a>**SEC-02** | see [SEC-10](#sec-10) |")`,
				`:1 cites ` + r + `:6: expected OPS-14 on register line 6, found row D-06 ("| D-06 | Capacity limits | [OPS-14](#ops-14) |")`,
			},
		},
		{
			name: "table separator",
			text: "Line one.\nBlocker [SEC-01](findings-register.md#sec-01) (`" + r + ":5`).",
			want: []string{`:2 cites ` + r + `:5: expected SEC-01 on register line 5, found no row ID ("|---|---|")`},
		},
		{
			name: "multi-ID, none matches",
			text: "OPS-14 or SEC-02 (`" + r + ":3`).",
			want: []string{`:1 cites ` + r + `:3: expected one of OPS-14, SEC-02 on register line 3, found row SEC-01 ("| <a name=\"sec-01\"></a>**SEC-01** | review not done |")`},
		},
		{
			name: "continuation checked",
			text: "SEC-01 (`" + r + ":3`, `:7`).",
			want: []string{`:1 cites ` + r + `:7: expected SEC-01 on register line 7, found row OPS-14 ("| <a name=\"ops-14\"></a>**OPS-14** | no retention |")`},
		},
		{
			name: "blank, past the end, bad range",
			text: "A (`" + r + ":2`), B (`" + r + ":11`),\nC (`" + r + ":9-10`), D (`" + r + ":4-3`).",
			want: []string{
				`:1 cites ` + r + `:2: line 2 is blank`,
				`:1 cites ` + r + `:11: past the end of the file (10 lines)`,
				`:2 cites ` + r + `:9-10: line 10 is blank`,
				`:2 cites ` + r + `:4-3: invalid line range`,
			},
		},
		{
			name: "blank wins over the ID check",
			text: "| F16 | INS-01 | `" + r + ":10` |",
			want: []string{`:1 cites ` + r + `:10: line 10 is blank`},
		},
		{
			name: "unrecognized forms",
			text: "See findings-register.md:3 and [row](findings-register.md#L4).",
			want: []string{
				`:1: unrecognized register citation "findings-register.md:3"; write it as ` + "`" + r + ":N` in backquotes",
				`:1: unrecognized register citation "findings-register.md#L4"; write it as ` + "`" + r + ":N` in backquotes",
			},
		},
		{
			name: "another file of the same name",
			text: "`docs/design/findings-register.md:3`",
			want: []string{`:1 cites docs/design/findings-register.md: not the findings register; cite it as ` + "`" + r + ":N`"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const p = "docs/security/x.md"
			problems, _ := checkRegisterRefs(register, []doc{{p, tc.text}})
			var want []string
			for _, w := range tc.want {
				want = append(want, p+w)
			}
			if strings.Join(problems, "\n") != strings.Join(want, "\n") {
				t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(problems, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

// TestDocRegisterCitationsFailOnInjectedStaleCitation cites the real
// register's SEC-01 row from a copy of a real document, once on the right
// line and once one line off, as when a row is inserted above it.
func TestDocRegisterCitationsFailOnInjectedStaleCitation(t *testing.T) {
	register, ok := readRepoFile(registerPath)
	if !ok {
		t.Fatalf("cannot read %s", registerPath)
	}
	row := 0
	for i, l := range strings.Split(register, "\n") {
		if strings.HasPrefix(l, `| <a name="sec-01"></a>**SEC-01**`) {
			row = i + 1
		}
	}
	if row == 0 {
		t.Fatal("no SEC-01 row in the register")
	}
	const p = "docs/security/reviewer-packet.md"
	text, ok := readRepoFile(p)
	if !ok {
		t.Fatalf("cannot read %s", p)
	}
	base, _ := checkRegisterRefs(register, []doc{{p, text}})
	for _, tc := range []struct {
		line int
		want string
	}{
		{row, ""},
		{row + 1, fmt.Sprintf("cites %s:%d: expected SEC-01 on register line %d", registerPath, row+1, row+1)},
	} {
		injected := text + fmt.Sprintf("\nProposed blocker [SEC-01](findings-register.md#sec-01)\n(`%s:%d`).\n", registerPath, tc.line)
		problems, _ := checkRegisterRefs(register, []doc{{p, injected}})
		added := problems[len(base):]
		switch {
		case tc.want == "" && len(added) != 0:
			t.Fatalf("citing line %d: unexpected problems %q", tc.line, added)
		case tc.want != "" && (len(added) != 1 || !strings.Contains(added[0], tc.want)):
			t.Fatalf("citing line %d: problems %q, want one containing %q", tc.line, added, tc.want)
		}
	}
}
