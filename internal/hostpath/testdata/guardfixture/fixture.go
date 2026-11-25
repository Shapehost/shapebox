// Package fixture is input for TestHostPathGuardFlagsFixture: every function
// named Bad* must be flagged by the SEC-16 guard, every Good* must not.
package fixture

import (
	"os"
	"path/filepath"
	"regexp"
)

var id = regexp.MustCompile(`^[0-9a-f]{32}$`)

// loose is anchored but admits '/' and "..": not an accepted validator.
var loose = regexp.MustCompile(`^[a-z./]{1,64}$`)

// Config is listed as configuration in the fixture tables.
type Config struct {
	Root string `json:"root"`
}

// Command is a record decoded from the wire.
type Command struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Loose string `json:"loose"`
	Other string `json:"other"`
}

func (c Command) Valid() bool {
	return id.MatchString(c.ID) && loose.MatchString(c.Loose) && c.Other == c.ID
}

func GoodValidatedField(cfg Config, c Command) string { return filepath.Join(cfg.Root, c.ID) }

func GoodEqualToValidated(cfg Config, c Command) string { return filepath.Join(cfg.Root, c.Other) }

func BadUnvalidatedField(cfg Config, c Command) string { return filepath.Join(cfg.Root, c.Name) }

func BadLooseRegexp(cfg Config, c Command) string { return filepath.Join(cfg.Root, c.Loose) }

func BadEntryParameter(cfg Config, name string) string { return filepath.Join(cfg.Root, name) }

func GoodEntryParameter(cfg Config, name string) (string, error) {
	if !id.MatchString(name) {
		return "", os.ErrInvalid
	}
	return filepath.Join(cfg.Root, name), nil
}

func GoodListing(cfg Config) []string {
	entries, _ := os.ReadDir(cfg.Root)
	var out []string
	for _, e := range entries {
		out = append(out, filepath.Join(cfg.Root, e.Name()))
	}
	return out
}

func BadLinkTarget(cfg Config) string {
	target, _ := os.Readlink(filepath.Join(cfg.Root, "current"))
	return filepath.Join(cfg.Root, target)
}

func badHelper(dir, name string) string { return filepath.Join(dir, name) }

func ThroughHelper(cfg Config, c Command) string { return badHelper(cfg.Root, c.Name) }

func goodHelper(dir, name string) string { return filepath.Join(dir, name) }

func ThroughGoodHelper(cfg Config, c Command) string { return goodHelper(cfg.Root, c.ID) }

func GoodConstant(cfg Config) string { return filepath.Join(cfg.Root, "state", "journal.json") }

// A parameter reassigned inside the function keeps both origins: the call
// site's constant and the assigned field (#655 review).
func badReassigned(name string, c Command) string {
	name = c.Name
	return filepath.Join("/owned", name)
}

func ThroughBadReassigned(c Command) string { return badReassigned("safe", c) }

func goodReassigned(name string, c Command) string {
	name = c.ID
	return filepath.Join("/owned", name)
}

func ThroughGoodReassigned(c Command) string { return goodReassigned("safe", c) }
