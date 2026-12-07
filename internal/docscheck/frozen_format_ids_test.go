package docscheck

import (
	"crypto/sha256"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Frozen signed-format identifiers (the Shapebox rename plan, PR #1002,
// §4.3.3 and §4.4; owner decision Q5 of 7 Dec 2026). These domain separators
// prefix bytes that are hashed or signed: changing one changes every digest
// and signature of its format. The Shapebox rename keeps them as opaque
// protocol constants; formats added after it use shapebox/<name>/vN.
//
// TestFrozenFormatIdentifiers parses every non-test Go file. It fails when
//   - one of the 121 literal agents-cloud/<name>/vN identifiers is missing
//     (renamed or removed), or a new agents-cloud/... identifier appears;
//   - a new identifier of that shape uses any prefix but shapebox/;
//   - a run-time family (frozenFormatFamilies) loses its fragment, moves it
//     to another file, builds it with another suffix, or its builders are
//     called with another member set or with a member that is not a literal;
//   - one of the 11 other-shape separators or the 8 backup format tags is
//     no longer in its file.
//
// 121 literals + 20 family members + 11 other separators = 152 frozen
// separators, plus the 8 backup format tags. All of it is pinned by digest,
// so a sweep that rewrites the lists together with the source still fails.

// frozenFormatIDs are the 121 literal agents-cloud/<name>/vN identifiers as
// Go literals: the plan's 119 (§4.3.3) and the two checkpoint damage fence
// identifiers #995 added before this guard landed. They never change.
var frozenFormatIDs = []string{
	"agents-cloud/audit/v1\x00",
	"agents-cloud/checkpoint-abort-command/v1",
	"agents-cloud/checkpoint-abort-fence/v1",
	"agents-cloud/checkpoint-cold-contained-recovery-command/v1",
	"agents-cloud/checkpoint-cold-contained-recovery-fence/v1",
	"agents-cloud/checkpoint-cold-disposal-command/v1",
	"agents-cloud/checkpoint-cold-disposal-fence/v1",
	"agents-cloud/checkpoint-cold-launch-recovery-command/v1",
	"agents-cloud/checkpoint-cold-launch-recovery-fence/v1",
	"agents-cloud/checkpoint-cold-origin/v1",
	"agents-cloud/checkpoint-cold-recovery-command/v1",
	"agents-cloud/checkpoint-damage-diagnosis/v1\x00",
	"agents-cloud/checkpoint-damage-fence-command/v1",
	"agents-cloud/checkpoint-damage-fence-result/v1",
	"agents-cloud/checkpoint-damage-foreign-name/v1\x00",
	"agents-cloud/checkpoint-damage-observation/v1",
	"agents-cloud/checkpoint-damage-probe/v1",
	"agents-cloud/checkpoint-disk-recovery/v1\x00",
	"agents-cloud/checkpoint-prior-ownership/v1",
	"agents-cloud/checkpoint-publication/v1\x00",
	"agents-cloud/checkpoint-recovery-probe/v1\x00",
	"agents-cloud/checkpoint-resume-disposal-command/v1",
	"agents-cloud/checkpoint-resume-disposal-execution/v1",
	"agents-cloud/checkpoint-resume-disposal-prepare/v1",
	"agents-cloud/checkpoint-resume-disposal-result/v1",
	"agents-cloud/checkpoint-resume-refusal-probe/v1",
	"agents-cloud/checkpoint-resume-retirement-command/v1",
	"agents-cloud/checkpoint-resume-retirement-execution/v1",
	"agents-cloud/checkpoint-resume-retirement-fence/v1",
	"agents-cloud/checkpoint-resume-retirement-prepare/v1",
	"agents-cloud/checkpoint-resume-retirement-refusal/v1",
	"agents-cloud/checkpoint-resume-retirement-result/v1",
	"agents-cloud/checkpoint-resume-transition/v1",
	"agents-cloud/checkpoint-suspend-abort/v1\x00",
	"agents-cloud/checkpoint-suspend-recovery-observation/v1\x00",
	"agents-cloud/checkpoint-suspend-recovery-probe/v1\x00",
	"agents-cloud/checkpoint-suspend-residue-disposal/v1\x00",
	"agents-cloud/checkpoint-suspend-residue-disposed/v1\x00",
	"agents-cloud/checkpoint-transition-ambiguous-absence/v1",
	"agents-cloud/checkpoint-transition-ambiguous-command/v1",
	"agents-cloud/checkpoint-transition-ambiguous-disposal-command/v1",
	"agents-cloud/checkpoint-transition-ambiguous-disposal-execution/v1",
	"agents-cloud/checkpoint-transition-ambiguous-disposal-prepare/v1",
	"agents-cloud/checkpoint-transition-ambiguous-disposal-result/v1",
	"agents-cloud/checkpoint-transition-ambiguous-execution/v1",
	"agents-cloud/checkpoint-transition-ambiguous-prepare/v1",
	"agents-cloud/checkpoint-transition-ambiguous-result/v1",
	"agents-cloud/checkpoint-transition-ambiguous-retirement/v1",
	"agents-cloud/checkpoint-transition-cleanup-command/v1",
	"agents-cloud/checkpoint-transition-cleanup-execution/v1",
	"agents-cloud/checkpoint-transition-collect-command/v1",
	"agents-cloud/checkpoint-transition-collect-execution/v1",
	"agents-cloud/checkpoint-transition-collect-result/v1",
	"agents-cloud/checkpoint-transition-dead-inventory/v1",
	"agents-cloud/checkpoint-transition-disposal-command/v1",
	"agents-cloud/checkpoint-transition-disposal-execution/v1",
	"agents-cloud/checkpoint-transition-disposal-prepare/v1",
	"agents-cloud/checkpoint-transition-disposal-result/v1",
	"agents-cloud/checkpoint-transition-exit-proof/v1",
	"agents-cloud/checkpoint-transition-ownership/v3",
	"agents-cloud/checkpoint-transition-payload-inventory/v1",
	"agents-cloud/checkpoint-transition-predecessor-disposal-command/v1",
	"agents-cloud/checkpoint-transition-predecessor-disposal-execution/v1",
	"agents-cloud/checkpoint-transition-predecessor-disposal-prepare/v1",
	"agents-cloud/checkpoint-transition-predecessor-disposal-result/v1",
	"agents-cloud/checkpoint-transition-probe/v1",
	"agents-cloud/checkpoint-transition-resume-command/v1",
	"agents-cloud/checkpoint-transition-resume-execution/v1",
	"agents-cloud/checkpoint-transition-resume-preparation-request/v1",
	"agents-cloud/checkpoint-transition-resume-preparation/v1",
	"agents-cloud/checkpoint-transition-resume-result/v1",
	"agents-cloud/checkpoint-transition-retirement/v1",
	"agents-cloud/checkpoint-transition-terminal-command/v1",
	"agents-cloud/checkpoint-transition-terminal-execution/v1",
	"agents-cloud/checkpoint-transition-terminal-prepare/v1",
	"agents-cloud/checkpoint-transition-terminal-result/v1",
	"agents-cloud/csrf/v1",
	"agents-cloud/desktop-ticket/v1\x00",
	"agents-cloud/enrollment/v1\x00",
	"agents-cloud/execution-grant/v1\x00",
	"agents-cloud/file-stream-request/v2\x00",
	"agents-cloud/file-stream-ticket/v2\x00",
	"agents-cloud/file-stream-warm-cleanup/v1\x00",
	"agents-cloud/file-stream-warm-cleanup/v2\x00",
	"agents-cloud/file-stream-warm-request/v1\x00",
	"agents-cloud/node-certificate-recovery/v1\x00",
	"agents-cloud/node-teardown-plan/v1\x00",
	"agents-cloud/node-teardown-receipt/v1\x00",
	"agents-cloud/ordinary-cleanup-accepted-resume/v1",
	"agents-cloud/ordinary-cleanup-collect/v1",
	"agents-cloud/ordinary-cleanup-plan/v1",
	"agents-cloud/ordinary-cleanup-remaining-shard/v1",
	"agents-cloud/ordinary-cleanup-remaining/v1",
	"agents-cloud/ordinary-cleanup-shard/v1",
	"agents-cloud/ordinary-cleanup-source-chain/v1",
	"agents-cloud/ordinary-cleanup-suspend/v1",
	"agents-cloud/ordinary-resume-cleanup-command/v1",
	"agents-cloud/ordinary-resume-cleanup-execution/v1",
	"agents-cloud/ordinary-resume-cleanup-preparation-request/v1",
	"agents-cloud/ordinary-resume-cleanup-result/v1",
	"agents-cloud/ordinary-resume-disposal-command/v1",
	"agents-cloud/ordinary-resume-disposal-execution/v1",
	"agents-cloud/ordinary-resume-disposal-preparation-request/v1",
	"agents-cloud/ordinary-resume-disposal-result/v1",
	"agents-cloud/ordinary-resume-recovery-command/v1",
	"agents-cloud/ordinary-resume-recovery-execution/v1",
	"agents-cloud/ordinary-resume-recovery-fence/v1",
	"agents-cloud/ordinary-resume-recovery-preparation-request/v1",
	"agents-cloud/ordinary-resume-recovery-repair-command/v1",
	"agents-cloud/ordinary-resume-recovery-repair-execution/v1",
	"agents-cloud/ordinary-resume-recovery-repair-preparation-request/v1",
	"agents-cloud/ordinary-resume-recovery-repair-result/v1",
	"agents-cloud/ordinary-resume-recovery-result/v1",
	"agents-cloud/ordinary-terminal-publication/v1\x00",
	"agents-cloud/qualification-provenance-acceptance/v1",
	"agents-cloud/qualification-provenance/v1",
	"agents-cloud/qualification-root-lane-binding/v1",
	"agents-cloud/terminal-ticket/v1\x00",
	"agents-cloud/transition-ownership-observation-request/v1",
	"agents-cloud/transition-ownership-observation-result/v1",
	"agents-cloud/unlaunched-resume-retirement/v1\x00",
}

// frozenFamily is a separator built at run time: Fragment + member +
// Suffix, in File only. Builders are the functions of File's package that
// take the member, with the index of that argument.
type frozenFamily struct {
	Fragment string
	Suffix   string
	File     string
	Builders map[string]int
	Members  []string
}

// frozenFormatFamilies are the run-time separators. Their members never
// change.
var frozenFormatFamilies = []frozenFamily{
	// "agents-cloud/" + kind + "/v1\x00": session, bootstrap and OIDC token hashes.
	{"agents-cloud/", "/v1\x00", "internal/auth/auth.go", map[string]int{"tokenHash": 0},
		[]string{"bootstrap", "oidc-browser", "oidc-state", "session"}},
	// "agents-cloud/preview-" + purpose + "/v1\x00": preview token hashes.
	{"agents-cloud/preview-", "/v1\x00", "internal/machines/preview_session.go", map[string]int{"previewToken": 0, "previewTokenHash": 1},
		[]string{"bootstrap", "session"}},
	// "agents-cloud/reboot/" + domain + "/v1\x00": reboot contract hashes.
	{"agents-cloud/reboot/", "/v1\x00", "internal/hostruntime/reboot_retirement.go", map[string]int{"rebootHash": 0},
		[]string{"collection-authority", "collection-command", "collection-intent", "collection-owner-subgraph",
			"collection-quarantined", "collection-repair", "command", "generation-set", "graph",
			"prepared-retirement", "registration", "retirement-intent", "retirement-result", "root"}},
}

// frozenOtherSeparators are hashed separators of another shape, as Go
// literals, each in its file. They never change.
var frozenOtherSeparators = map[string]string{
	"agents-cloud-reboot-fence-v1":                              "internal/machines/reboot_v3.go",
	"agents-cloud-reboot-fence-v2":                              "internal/machines/reboot_v3.go",
	"agents-cloud-reboot-root-v1\x00":                           "internal/hostruntime/reboot_retirement_authority.go",
	"agents-cloud-reboot-collection-result-v1\x00":              "internal/machines/reboot_collection.go",
	"agents-cloud-host-stack-v1\n":                              "internal/hoststack/hoststack.go",
	"agents-cloud-wrapping-key-id\x00":                          "internal/cprecovery/keys.go",
	"agents-cloud-preview-origin-v1":                            "internal/previeworigin/policy.go",
	"agents-cloud-lab-network-payload-v1\n%s\n%d\n%s\n%d\n%d\n": "internal/labnetwork/protocol.go",
	"agents-cloud-lab-network-request-v1":                       "internal/labnetwork/protocol.go",
	"agents-cloud-lab-network-response-v1":                      "internal/labnetwork/protocol.go",
	"agents-cloud-lab-network-journal-v1\n":                     "internal/labnetwork/server.go",
}

// frozenBackupFormats are the control-plane backup and recovery file format
// tags (§4.4): version tags inside JSON files, checked on restore. They
// never change.
var frozenBackupFormats = map[string]string{
	"agents-cloud-control-plane-backup-v1":              "internal/cprecovery/backup.go",
	"agents-cloud-control-plane-keys-v1":                "internal/cprecovery/keys.go",
	"agents-cloud-control-plane-custody-identity-v1":    "internal/cprecovery/keys.go",
	"agents-cloud-control-plane-restore-receipt-v1":     "internal/cprecovery/receipt.go",
	"agents-cloud-control-plane-restore-receipt-v2":     "internal/cprecovery/receipt.go",
	"agents-cloud-control-plane-backup-verification-v1": "internal/cprecovery/schedule.go",
	"agents-cloud-control-plane-backup-status-v1":       "internal/cprecovery/schedule.go",
	"agents-cloud-control-plane-backup-sealed-v1":       "internal/cprecovery/seal.go",
}

// renamedFormatIDs are agents-cloud identifiers that a later rename slice
// replaces (not frozen): the release manifest domain changes with the
// product in manifest format 4 (Q6, slice R5).
var renamedFormatIDs = map[string]bool{
	"agents-cloud/release-manifest/v1\x00": true,
}

// frozenFormatSHA256 is the SHA-256 of frozenFormatLines. It never changes.
const frozenFormatSHA256 = "2831a9ae4dd4aa921cc11f49ee347be3a99848035edf8cd0917c66b3e276dc0f"

var (
	// formatIDRE is the shape of a domain separator: prefix/name[/name]/vN,
	// optionally NUL-terminated.
	formatIDRE = regexp.MustCompile(`^[a-z][a-z0-9.-]*(/[a-z0-9][a-z0-9.-]*)+/v[0-9]+\x00?$`)
	newIDRE    = regexp.MustCompile(`^shapebox(/[a-z0-9][a-z0-9-]*)+/v[0-9]+\x00?$`)
)

const frozenPrefix = "agents-cloud/"

// frozenFormatLines is every frozen item as one line each, sorted.
func frozenFormatLines() []string {
	lines := append([]string(nil), frozenFormatIDs...)
	for _, f := range frozenFormatFamilies {
		var b []string
		for name, i := range f.Builders {
			b = append(b, name+":"+strconv.Itoa(i))
		}
		sort.Strings(b)
		m := append([]string(nil), f.Members...)
		sort.Strings(m)
		lines = append(lines, "family\x1f"+f.Fragment+"\x1f"+f.Suffix+"\x1f"+f.File+"\x1f"+strings.Join(b, ",")+"\x1f"+strings.Join(m, ","))
	}
	for v, file := range frozenOtherSeparators {
		lines = append(lines, "separator\x1f"+v+"\x1f"+file)
	}
	for v, file := range frozenBackupFormats {
		lines = append(lines, "backup\x1f"+v+"\x1f"+file)
	}
	sort.Strings(lines)
	return lines
}

func frozenFormatDigest() string {
	sum := sha256.Sum256([]byte(strings.Join(frozenFormatLines(), "\n")))
	return hex.EncodeToString(sum[:])
}

// formatLiteral is one string literal of a non-test Go file.
type formatLiteral struct {
	value string
	file  string
	line  int
}

// builderCall is one call of a plain function name in a non-test Go file:
// its arguments' literal values ("" and lit false when not a literal), and
// whether each argument is a parameter of the enclosing function.
type builderCall struct {
	fn     string
	dir    string
	file   string
	line   int
	caller string
	args   []callArg
}

type callArg struct {
	value string
	lit   bool
	param bool
}

// formatConcat is one literal + expression + literal run of a string
// concatenation in a non-test Go file: how a family separator is built.
type formatConcat struct {
	prefix, suffix string
	file           string
	line           int
}

// concatOperands flattens a chain of + into its operands.
func concatOperands(e ast.Expr) []ast.Expr {
	if b, ok := e.(*ast.BinaryExpr); ok && b.Op == token.ADD {
		return append(concatOperands(b.X), concatOperands(b.Y)...)
	}
	if p, ok := e.(*ast.ParenExpr); ok {
		return concatOperands(p.X)
	}
	return []ast.Expr{e}
}

func stringLit(e ast.Expr) (string, bool) {
	l, ok := e.(*ast.BasicLit)
	if !ok || l.Kind != token.STRING {
		return "", false
	}
	v, err := strconv.Unquote(l.Value)
	return v, err == nil
}

// scanGoSource returns the string literals (except import paths), the
// literal + expression + literal concatenations and the plain-identifier
// calls of every non-test Go file in the repository. It skips .git,
// node_modules, private/ and testdata/ directories.
func scanGoSource(t *testing.T, root string) ([]formatLiteral, []formatConcat, []builderCall) {
	t.Helper()
	var lits []formatLiteral
	var concats []formatConcat
	var calls []builderCall
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			switch e.Name() {
			case ".git", "node_modules", "private", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		imports := map[*ast.BasicLit]bool{}
		for _, s := range f.Imports {
			imports[s.Path] = true
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if b, ok := n.(*ast.BinaryExpr); ok && b.Op == token.ADD {
				ops := concatOperands(b)
				for i := 0; i+2 < len(ops); i++ {
					pre, ok1 := stringLit(ops[i])
					_, mid := stringLit(ops[i+1])
					suf, ok2 := stringLit(ops[i+2])
					if ok1 && ok2 && !mid {
						concats = append(concats, formatConcat{pre, suf, rel, fset.Position(ops[i].Pos()).Line})
					}
				}
				return true
			}
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING || imports[lit] {
				return true
			}
			v, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Errorf("%s: %v", rel, err)
				return true
			}
			lits = append(lits, formatLiteral{v, rel, fset.Position(lit.Pos()).Line})
			return true
		})
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			params := map[string]bool{}
			for _, fl := range fn.Type.Params.List {
				for _, n := range fl.Names {
					params[n.Name] = true
				}
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				c, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				id, ok := c.Fun.(*ast.Ident)
				if !ok {
					return true
				}
				bc := builderCall{fn: id.Name, dir: path.Dir(rel), file: rel, line: fset.Position(c.Pos()).Line, caller: fn.Name.Name}
				for _, a := range c.Args {
					var ca callArg
					switch a := a.(type) {
					case *ast.BasicLit:
						if a.Kind == token.STRING {
							ca.value, _ = strconv.Unquote(a.Value)
							ca.lit = true
						}
					case *ast.Ident:
						ca.param = params[a.Name]
					}
					bc.args = append(bc.args, ca)
				}
				calls = append(calls, bc)
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return lits, concats, calls
}

func TestFrozenFormatIdentifiers(t *testing.T) {
	if got := frozenFormatDigest(); got != frozenFormatSHA256 {
		t.Fatalf("the frozen signed-format identifier lists changed (sha256 %s, pinned %s): the agents-cloud separators are hashed or signed and never change; new formats use shapebox/<name>/vN", got, frozenFormatSHA256)
	}
	members := 0
	for _, f := range frozenFormatFamilies {
		members += len(f.Members)
	}
	if n := len(frozenFormatIDs) + members + len(frozenOtherSeparators); len(frozenFormatIDs) != 121 || n != 152 || len(frozenBackupFormats) != 8 {
		t.Fatalf("%d literal identifiers, %d frozen separators, %d backup formats; want 121, 152, 8", len(frozenFormatIDs), n, len(frozenBackupFormats))
	}
	frozen := map[string]bool{}
	for _, id := range frozenFormatIDs {
		if !formatIDRE.MatchString(id) || !strings.HasPrefix(id, frozenPrefix) || frozen[id] {
			t.Fatalf("bad or duplicate frozen identifier %q", id)
		}
		frozen[id] = true
	}
	lits, concats, calls := scanGoSource(t, repoRoot)
	for _, p := range checkFormatLiterals(lits, frozen) {
		t.Error(p)
	}
	for _, p := range checkFamilySuffixes(concats) {
		t.Error(p)
	}
	for _, p := range checkFamilyMembers(calls) {
		t.Error(p)
	}
}

// checkFormatLiterals returns the guard's findings on literals.
func checkFormatLiterals(lits []formatLiteral, frozen map[string]bool) []string {
	var out []string
	seen := map[string]bool{}
	fragments := map[string]string{}
	for _, f := range frozenFormatFamilies {
		fragments[f.Fragment] = f.File
	}
	fixed := map[string]string{}
	for v, file := range frozenOtherSeparators {
		fixed[v] = file
	}
	for v, file := range frozenBackupFormats {
		fixed[v] = file
	}
	for _, l := range lits {
		at := l.file + ":" + strconv.Itoa(l.line)
		if file, ok := fixed[l.value]; ok && file == l.file {
			seen["fixed\x1f"+l.value] = true
		}
		switch {
		case frozen[l.value]:
			seen[l.value] = true
		case renamedFormatIDs[l.value]:
		case strings.HasPrefix(l.value, frozenPrefix) && !formatIDRE.MatchString(l.value):
			if file, ok := fragments[l.value]; ok && file == l.file {
				seen["fragment\x1f"+l.value] = true
				continue
			}
			out = append(out, at+": "+strconv.Quote(l.value)+" builds a new agents-cloud/... identifier; new formats use shapebox/<name>/vN")
		case strings.HasPrefix(l.value, frozenPrefix):
			out = append(out, at+": new or changed identifier "+strconv.Quote(l.value)+": the agents-cloud/<name>/vN identifiers are frozen; new formats use shapebox/<name>/vN")
		case formatIDRE.MatchString(l.value) && !newIDRE.MatchString(l.value):
			out = append(out, at+": identifier "+strconv.Quote(l.value)+" uses neither a frozen agents-cloud/ identifier nor shapebox/<name>/vN")
		}
	}
	var missing []string
	for id := range frozen {
		if !seen[id] {
			missing = append(missing, strconv.Quote(id))
		}
	}
	for f, file := range fragments {
		if !seen["fragment\x1f"+f] {
			missing = append(missing, "fragment "+strconv.Quote(f)+" in "+file)
		}
	}
	for v, file := range fixed {
		if !seen["fixed\x1f"+v] {
			missing = append(missing, strconv.Quote(v)+" in "+file)
		}
	}
	sort.Strings(missing)
	for _, m := range missing {
		out = append(out, "frozen signed-format identifier "+m+" is no longer in the Go source: it was renamed, moved or removed; frozen identifiers never change")
	}
	return out
}

// checkFamilySuffixes returns the guard's findings on how the run-time
// families are built: each fragment is followed by a member and exactly its
// frozen suffix, in its file (a v1 to v2 bump of a family is a new format).
func checkFamilySuffixes(concats []formatConcat) []string {
	var out []string
	for _, f := range frozenFormatFamilies {
		built := false
		for _, c := range concats {
			if c.prefix != f.Fragment {
				continue
			}
			if c.file == f.File && c.suffix == f.Suffix {
				built = true
				continue
			}
			out = append(out, c.file+":"+strconv.Itoa(c.line)+": "+strconv.Quote(f.Fragment)+" + member + "+strconv.Quote(c.suffix)+" is not the frozen family "+strconv.Quote(f.Fragment+"<member>"+f.Suffix)+" of "+f.File+"; new formats use shapebox/<name>/vN")
		}
		if !built {
			out = append(out, "frozen family "+strconv.Quote(f.Fragment+"<member>"+f.Suffix)+" is no longer built in "+f.File+": frozen identifiers never change")
		}
	}
	return out
}

// checkFamilyMembers returns the guard's findings on the builders of the
// run-time families: every call passes a literal member (or, inside another
// builder of the family, that builder's own parameter), and the members
// used are exactly the frozen ones.
func checkFamilyMembers(calls []builderCall) []string {
	var out []string
	for _, f := range frozenFormatFamilies {
		dir := path.Dir(f.File)
		used := map[string]bool{}
		for _, c := range calls {
			i, ok := f.Builders[c.fn]
			if !ok || c.dir != dir {
				continue
			}
			at := c.file + ":" + strconv.Itoa(c.line)
			if i >= len(c.args) {
				out = append(out, at+": "+c.fn+" call without its member argument")
				continue
			}
			a := c.args[i]
			_, inBuilder := f.Builders[c.caller]
			switch {
			case a.lit:
				used[a.value] = true
			case a.param && inBuilder:
			default:
				out = append(out, at+": "+c.fn+" member of "+strconv.Quote(f.Fragment)+" is not a literal; the guard cannot check it")
			}
		}
		want := map[string]bool{}
		for _, m := range f.Members {
			want[m] = true
			if !used[m] {
				out = append(out, "frozen member "+strconv.Quote(m)+" of "+strconv.Quote(f.Fragment)+" ("+f.File+") is no longer used: it was renamed or removed; frozen identifiers never change")
			}
		}
		var extra []string
		for m := range used {
			if !want[m] {
				extra = append(extra, m)
			}
		}
		sort.Strings(extra)
		for _, m := range extra {
			out = append(out, "new member "+strconv.Quote(m)+" of the frozen family "+strconv.Quote(f.Fragment)+": new formats use shapebox/<name>/vN")
		}
	}
	return out
}

// TestFrozenFormatGuardRefuses runs the guard over planted literals and
// calls.
func TestFrozenFormatGuardRefuses(t *testing.T) {
	frozen := map[string]bool{}
	for _, id := range frozenFormatIDs {
		frozen[id] = true
	}
	all := func(extra ...formatLiteral) []formatLiteral {
		var lits []formatLiteral
		for _, id := range frozenFormatIDs {
			lits = append(lits, formatLiteral{id, "x.go", 1})
		}
		for _, f := range frozenFormatFamilies {
			lits = append(lits, formatLiteral{f.Fragment, f.File, 1})
		}
		for v, file := range frozenOtherSeparators {
			lits = append(lits, formatLiteral{v, file, 1})
		}
		for v, file := range frozenBackupFormats {
			lits = append(lits, formatLiteral{v, file, 1})
		}
		return append(lits, extra...)
	}
	if p := checkFormatLiterals(all(formatLiteral{"shapebox/new-format/v1\x00", "x.go", 2}, formatLiteral{"math/rand/v2x", "x.go", 3}, formatLiteral{"agents-cloud/release-manifest/v1\x00", "x.go", 4}), frozen); len(p) != 0 {
		t.Fatalf("a shapebox/ identifier was refused: %v", p)
	}
	renamed := all()
	for i := range renamed {
		switch renamed[i].value {
		case "agents-cloud/csrf/v1":
			renamed[i].value = "shapebox/csrf/v1"
		case "agents-cloud-host-stack-v1\n":
			renamed[i].value = "shapebox-host-stack-v1\n"
		case "agents-cloud-control-plane-keys-v1":
			renamed[i].value = "shapebox-control-plane-keys-v1"
		}
	}
	for name, c := range map[string]struct {
		lits []formatLiteral
		want string
	}{
		"renamed":           {renamed, `"agents-cloud/csrf/v1" is no longer in the Go source`},
		"renamed separator": {renamed, `"agents-cloud-host-stack-v1\n" in internal/hoststack/hoststack.go is no longer`},
		"renamed backup":    {renamed, `"agents-cloud-control-plane-keys-v1" in internal/cprecovery/keys.go is no longer`},
		"new agents-cloud":  {all(formatLiteral{"agents-cloud/new-format/v1", "x.go", 2}), "new formats use shapebox/<name>/vN"},
		"other prefix":      {all(formatLiteral{"shape-box/new-format/v1\x00", "x.go", 2}), "neither a frozen"},
		"superseded name":   {all(formatLiteral{"kiln/new-format/v1\x00", "x.go", 2}), "neither a frozen"},
		"new fragment":      {all(formatLiteral{"agents-cloud/new-", "x.go", 2}), "builds a new agents-cloud"},
		"moved fragment":    {all(formatLiteral{"agents-cloud/reboot/", "x.go", 2}), "builds a new agents-cloud"},
		"changed version":   {all(formatLiteral{"agents-cloud/csrf/v2", "x.go", 2}), "frozen; new formats use shapebox"},
	} {
		p := checkFormatLiterals(c.lits, frozen)
		if len(p) == 0 || !strings.Contains(strings.Join(p, "\n"), c.want) {
			t.Errorf("%s: got %v, want %q", name, p, c.want)
		}
	}

	builtAll := func(extra ...formatConcat) []formatConcat {
		var out []formatConcat
		for _, f := range frozenFormatFamilies {
			out = append(out, formatConcat{f.Fragment, f.Suffix, f.File, 1})
		}
		return append(out, extra...)
	}
	if p := checkFamilySuffixes(builtAll(formatConcat{"shapebox/", "/v1\x00", "x.go", 2})); len(p) != 0 {
		t.Fatalf("frozen family builds refused: %v", p)
	}
	var unbuilt []formatConcat
	for _, c := range builtAll() {
		if c.prefix != "agents-cloud/reboot/" {
			unbuilt = append(unbuilt, c)
		}
	}
	for name, c := range map[string]struct {
		concats []formatConcat
		want    string
	}{
		"bumped suffix": {append(unbuilt, formatConcat{"agents-cloud/reboot/", "/v2\x00", "internal/hostruntime/reboot_retirement.go", 37}), `"/v2\x00" is not the frozen family`},
		"unbuilt":       {unbuilt, `frozen family "agents-cloud/reboot/<member>/v1\x00" is no longer built`},
		"moved build":   {builtAll(formatConcat{"agents-cloud/preview-", "/v1\x00", "internal/machines/other.go", 2}), "is not the frozen family"},
	} {
		p := checkFamilySuffixes(c.concats)
		if len(p) == 0 || !strings.Contains(strings.Join(p, "\n"), c.want) {
			t.Errorf("%s: got %v, want %q", name, p, c.want)
		}
	}

	member := func(fn, dir, value string) builderCall {
		return builderCall{fn: fn, dir: dir, file: dir + "/x.go", line: 1, caller: "f", args: []callArg{{value: value, lit: true}, {value: value, lit: true}}}
	}
	calls := func(extra ...builderCall) []builderCall {
		var out []builderCall
		for _, f := range frozenFormatFamilies {
			for name := range f.Builders {
				for _, m := range f.Members {
					out = append(out, member(name, path.Dir(f.File), m))
				}
			}
		}
		return append(out, extra...)
	}
	if p := checkFamilyMembers(calls(member("tokenHash", "internal/enrollment", "anything"),
		builderCall{fn: "previewTokenHash", dir: "internal/machines", caller: "previewToken", args: []callArg{{}, {param: true}}})); len(p) != 0 {
		t.Fatalf("frozen members refused: %v", p)
	}
	var dropped []builderCall
	for _, c := range calls() {
		if c.fn != "rebootHash" || c.args[0].value != "graph" {
			dropped = append(dropped, c)
		}
	}
	for name, c := range map[string]struct {
		calls []builderCall
		want  string
	}{
		"renamed member": {dropped, `frozen member "graph" of "agents-cloud/reboot/"`},
		"new member":     {calls(member("tokenHash", "internal/auth", "api-key")), `new member "api-key" of the frozen family "agents-cloud/"`},
		"variable member": {calls(builderCall{fn: "rebootHash", dir: "internal/hostruntime", file: "internal/hostruntime/x.go", caller: "f", args: []callArg{{param: true}}}),
			"is not a literal"},
	} {
		p := checkFamilyMembers(c.calls)
		if len(p) == 0 || !strings.Contains(strings.Join(p, "\n"), c.want) {
			t.Errorf("%s: got %v, want %q", name, p, c.want)
		}
	}
}
