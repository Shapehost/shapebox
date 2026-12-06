package securityepoch

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
)

// SourcePath is this file's sibling that declares Current, relative to the module
// root. release-build reads the epoch of the source it builds from there.
const SourcePath = "internal/securityepoch/epoch.go"

var decimal = regexp.MustCompile(`^(0|[1-9][0-9]{0,4})$`)

// ErrSource means the source file does not declare Current in the one accepted form.
var ErrSource = errors.New("security epoch source invalid")

// ParseCurrent returns the value of Current in the Go source of SourcePath. It accepts
// only one top-level, untyped `Current` constant whose value is a plain decimal
// literal from 0 to MaxEpoch, so the value never depends on another declaration.
func ParseCurrent(src []byte) (int, error) {
	f, e := parser.ParseFile(token.NewFileSet(), SourcePath, src, parser.SkipObjectResolution)
	if e != nil || f.Name.Name != "securityepoch" {
		return 0, ErrSource
	}
	value, found := 0, 0
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || (g.Tok != token.CONST && g.Tok != token.VAR) {
			continue
		}
		for _, s := range g.Specs {
			v := s.(*ast.ValueSpec)
			for i, n := range v.Names {
				if n.Name != "Current" {
					continue
				}
				found++
				if g.Tok != token.CONST || v.Type != nil || len(v.Values) != len(v.Names) {
					return 0, ErrSource
				}
				l, ok := v.Values[i].(*ast.BasicLit)
				if !ok || l.Kind != token.INT || !decimal.MatchString(l.Value) {
					return 0, ErrSource
				}
				value, _ = strconv.Atoi(l.Value)
			}
		}
	}
	if found != 1 || value > MaxEpoch {
		return 0, ErrSource
	}
	return value, nil
}
