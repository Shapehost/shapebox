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

	"github.com/shapehost/shapebox/internal/metrics/rulecheck"
)

// Anchor links into the findings register. Documents link a finding row by
// its anchor (`findings-register.md#sec-01`) and the register links its own
// rows and sections (`(#sec-65)`, `(#summary)`). Nothing else checks that
// the anchor still exists, so a renamed or removed `<a name>` would leave a
// dead link.

var (
	// inlineLinkRE matches an inline Markdown link destination with a
	// fragment, `](path#frag)` or `](#frag)`, optionally in angle brackets
	// and with a title.
	inlineLinkRE = regexp.MustCompile(`\]\(\s*<?([^()\s<>#]*)#([^()\s<>]*?)>?(?:\s+"[^"]*")?\s*\)`)
	// refLinkRE matches a link reference definition with a fragment,
	// `[label]: path#frag`.
	refLinkRE = regexp.MustCompile(`(?m)^ {0,3}\[[^\]]+\]:\s*<?([^\s<>#]*)#([^\s<>]*?)>?(?:\s|$)`)
	// htmlAnchorRE matches an HTML anchor the register defines,
	// `<a name="sec-01"></a>` (or `id=`).
	htmlAnchorRE = regexp.MustCompile(`<a\s+(?:name|id)="([^"]*)"`)
)

func htmlAnchorCounts(text string) map[string]int {
	anchors := map[string]int{}
	fenced := false
	for line := range strings.SplitSeq(text, "\n") {
		// Follow rulecheck.Section for fenced examples.
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
			continue
		}
		if !fenced {
			for _, m := range htmlAnchorRE.FindAllStringSubmatch(line, -1) {
				anchors[m[1]]++
			}
		}
	}
	return anchors
}

// markdownAnchorTargets returns how many targets fragment frag has in the
// document: each HTML anchor of that name, plus one if a heading has that
// GitHub anchor. Heading anchors come from rulecheck.Section, the slug rules
// the alert runbook links already use (duplicate headings get -1, -2 …;
// headings in code fences do not count).
func markdownAnchorTargets(text string, anchors map[string]int, frag string) int {
	n := anchors[frag]
	if _, ok := rulecheck.Section(text, frag); ok {
		n++
	}
	return n
}

// checkRegisterAnchors checks every Markdown link into the register that
// carries a fragment: in another document, an inline link or reference
// definition whose path names findings-register.md; in the register itself,
// also a bare `#frag`. The path must resolve to the register relative to the
// linking document, and the fragment must name exactly one target: one HTML
// anchor or one heading, not both and not a duplicated anchor. Links with a
// URL scheme are not checked. It returns one message per problem and the
// number of links checked.
func checkRegisterAnchors(register string, docs []doc) (problems []string, n int) {
	anchors := htmlAnchorCounts(register)
	targets := map[string]int{}
	for _, d := range docs {
		self := d.path == registerPath
		for _, re := range []*regexp.Regexp{inlineLinkRE, refLinkRE} {
			for _, m := range re.FindAllStringSubmatchIndex(d.text, -1) {
				dest, frag := d.text[m[2]:m[3]], d.text[m[4]:m[5]]
				switch {
				case strings.Contains(dest, ":"):
					continue // a URL, not a repository link
				case dest == "" && !self:
					continue // the document's own anchor
				case dest != "" && path.Base(dest) != "findings-register.md":
					continue
				}
				n++
				at := fmt.Sprintf("%s:%d: link to %s#%s", d.path, strings.Count(d.text[:m[0]], "\n")+1, dest, frag)
				if dest != "" && path.Join(path.Dir(d.path), dest) != registerPath {
					problems = append(problems, fmt.Sprintf("%s: the path does not resolve to %s from this document", at, registerPath))
					continue
				}
				c, ok := targets[frag]
				if !ok {
					c = markdownAnchorTargets(register, anchors, frag)
					targets[frag] = c
				}
				switch {
				case c == 0:
					problems = append(problems, fmt.Sprintf("%s: the register has no anchor %q (no <a name> and no heading)", at, frag))
				case c > 1:
					problems = append(problems, fmt.Sprintf("%s: anchor %q names %d targets in the register (duplicate <a name>, or an <a name> equal to a heading anchor)", at, frag, c))
				}
			}
		}
	}
	return problems, n
}

// anchorLinkingDocs returns every Markdown file in the repository, the
// register and dated reports included, in lexical order. It skips .git,
// node_modules and every private/ directory (evidence folders keep material
// there that must not be read).
//
// Dated reports and the historical M5 runbooks are kept, unlike for line
// citations: a line citation records a line on its date, but a row anchor
// names a row ID, which is never renumbered or removed, and every link in
// them resolved when this test was added. A register change that would break
// one should keep the old anchor, not edit the report.
func anchorLinkingDocs(t *testing.T) []doc {
	t.Helper()
	var docs []doc
	err := walkRepo(repoRoot, func(p string, e fs.DirEntry, err error) error {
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
		if !e.Type().IsRegular() || !strings.HasSuffix(p, ".md") {
			return nil
		}
		rel, err := filepath.Rel(repoRoot, p)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		docs = append(docs, doc{filepath.ToSlash(rel), string(b)})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return docs
}

// TestRegisterAnchorLinks checks every anchor link into the findings
// register, from the register itself and from every other Markdown file.
func TestRegisterAnchorLinks(t *testing.T) {
	register, ok := readRepoFile(registerPath)
	if !ok {
		t.Fatalf("cannot read %s", registerPath)
	}
	docs := anchorLinkingDocs(t)
	problems, n := checkRegisterAnchors(register, docs)
	// A floor that catches a change of link format, not an exact count:
	// about 1,300 links when this test was added.
	if n < 500 {
		t.Fatalf("found only %d register anchor links in %d Markdown files; has the link format changed?", n, len(docs))
	}
	t.Logf("checked %d register anchor links in %d Markdown files", n, len(docs))
	for _, p := range problems {
		t.Error(p + " — link an existing register anchor, or keep the old <a name> when renaming one")
	}
}

func TestCheckRegisterAnchors(t *testing.T) {
	register := strings.Join([]string{
		"# Register",
		"",
		"See [Summary](#summary), [SEC-02](#sec-02) and [notes](#notes-1).",
		"",
		"## Summary",
		"",
		"## Notes",
		"",
		"## Notes",
		"",
		"```",
		"## Fenced heading",
		"```",
		"",
		"## SEC — M7-03 security",
		"",
		`| <a name="sec-01"></a>**SEC-01** | see [SEC-03](#sec-03) |`,
		`| <a name="sec-02"></a>**SEC-02** | x |`,
		`| <a name="sec-02"></a>**SEC-02** | duplicate |`,
		`| <a name="summary"></a>**X-01** | anchor equal to a heading |`,
		`| <a id="ops-01"></a>**OPS-01** | id attribute |`,
		"",
	}, "\n")
	const r = registerPath
	for _, tc := range []struct {
		name, path, text string
		want             []string // problems, after the path prefix
		n                int
	}{
		{name: "row anchor, relative path", path: "docs/security/x.md", text: "[SEC-01](findings-register.md#sec-01)", n: 1},
		{name: "row anchor from another directory", path: "docs/x.md", text: "Blocker [SEC-01](security/findings-register.md#sec-01 \"title\").", n: 1},
		{name: "angle brackets and id attribute", path: "docs/reports/y.md", text: "[OPS-01](<../security/findings-register.md#ops-01>)", n: 1},
		{name: "heading anchor, punctuation dropped", path: "README.md", text: "[SEC](docs/security/findings-register.md#sec--m7-03-security)", n: 1},
		{name: "second duplicate heading", path: "docs/x.md", text: "[n](security/findings-register.md#notes-1)", n: 1},
		{name: "reference definition", path: "docs/x.md", text: "[SEC-01][s]\n\n[s]: security/findings-register.md#sec-01\n", n: 1},
		{name: "own anchors and other files ignored", path: "docs/x.md", text: "[a](#nope) [b](threat-model.md#nope) [c](security/threat-model.md#nope)"},
		{name: "URLs ignored", path: "docs/x.md", text: "[a](https://example.com/docs/security/findings-register.md#nope)"},
		{
			name: "missing anchor", path: "docs/x.md", text: "Intro.\n[SEC-09](security/findings-register.md#sec-09)", n: 1,
			want: []string{`:2: link to security/findings-register.md#sec-09: the register has no anchor "sec-09" (no <a name> and no heading)`},
		},
		{
			name: "typo and case", path: "docs/x.md", text: "[a](security/findings-register.md#sec-1) [b](security/findings-register.md#SEC-01)", n: 2,
			want: []string{
				`:1: link to security/findings-register.md#sec-1: the register has no anchor "sec-1" (no <a name> and no heading)`,
				`:1: link to security/findings-register.md#SEC-01: the register has no anchor "SEC-01" (no <a name> and no heading)`,
			},
		},
		{
			name: "fenced heading is not an anchor", path: "docs/x.md", text: "[f](security/findings-register.md#fenced-heading)", n: 1,
			want: []string{`:1: link to security/findings-register.md#fenced-heading: the register has no anchor "fenced-heading" (no <a name> and no heading)`},
		},
		{
			name: "duplicate anchor", path: "docs/x.md", text: "[SEC-02](security/findings-register.md#sec-02)", n: 1,
			want: []string{`:1: link to security/findings-register.md#sec-02: anchor "sec-02" names 2 targets in the register (duplicate <a name>, or an <a name> equal to a heading anchor)`},
		},
		{
			name: "path does not resolve", path: "docs/x.md", text: "[SEC-01](findings-register.md#sec-01)\n[ref]: ../security/findings-register.md#sec-01", n: 2,
			want: []string{
				`:1: link to findings-register.md#sec-01: the path does not resolve to ` + r + ` from this document`,
				`:2: link to ../security/findings-register.md#sec-01: the path does not resolve to ` + r + ` from this document`,
			},
		},
		{
			name: "the register's own links", path: r, text: register, n: 4,
			want: []string{
				`:3: link to #summary: anchor "summary" names 2 targets in the register (duplicate <a name>, or an <a name> equal to a heading anchor)`,
				`:3: link to #sec-02: anchor "sec-02" names 2 targets in the register (duplicate <a name>, or an <a name> equal to a heading anchor)`,
				`:17: link to #sec-03: the register has no anchor "sec-03" (no <a name> and no heading)`,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			problems, n := checkRegisterAnchors(register, []doc{{tc.path, tc.text}})
			var want []string
			for _, w := range tc.want {
				want = append(want, tc.path+w)
			}
			if strings.Join(problems, "\n") != strings.Join(want, "\n") {
				t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(problems, "\n"), strings.Join(want, "\n"))
			}
			if n != tc.n {
				t.Fatalf("checked %d links, want %d", n, tc.n)
			}
		})
	}
}
