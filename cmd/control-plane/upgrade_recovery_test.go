package main

import (
	"flag"
	"io"
	"strings"
	"testing"
)

func TestUpgradeRecoveryObserverFlags(t *testing.T) {
	fd := "--upgrade-recovery-observer-fd=3"
	grant := "--upgrade-recovery-authorization-sha256=" + strings.Repeat("a", 64)
	exe := "--upgrade-recovery-cli-sha256=" + strings.Repeat("b", 64)
	for name, tc := range map[string]struct {
		args                   []string
		launch, historical, ok bool
	}{
		"absent":               {ok: true},
		"other observer alone": {launch: true, ok: true},
		"complete":             {args: []string{exe, grant, fd}, ok: true},
		"both":                 {args: []string{fd, grant, exe}, launch: true},
		"historical":           {args: []string{fd, grant, exe}, historical: true},
		"missing fd":           {args: []string{grant, exe}},
		"missing grant":        {args: []string{fd, exe}},
		"missing image":        {args: []string{fd, grant}},
		"descriptor":           {args: []string{fd + "0", grant, exe}},
		"repeated fd":          {args: []string{fd, fd, grant, exe}},
		"repeated grant":       {args: []string{fd, grant, exe, grant}},
		"repeated image":       {args: []string{fd, grant, exe, exe}},
		"same pin":             {args: []string{fd, grant, strings.Replace(exe, strings.Repeat("b", 64), strings.Repeat("a", 64), 1)}},
		"truncated":            {args: []string{fd, grant[:len(grant)-1], exe}},
		"zero":                 {args: []string{fd, grant, strings.Replace(exe, strings.Repeat("b", 64), strings.Repeat("0", 64), 1)}},
	} {
		t.Run(name, func(t *testing.T) {
			var f recoveryObserverFlags
			flags := flag.NewFlagSet("recovery", flag.ContinueOnError)
			flags.SetOutput(io.Discard)
			f.register(flags)
			if ok := flags.Parse(tc.args) == nil && flags.NArg() == 0 && f.valid(tc.launch, tc.historical); ok != tc.ok {
				t.Fatal("unexpected flag acceptance", ok)
			}
		})
	}
}
