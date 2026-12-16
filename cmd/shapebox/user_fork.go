package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"

	"github.com/shapehost/shapebox/internal/androidruntime"
)

// userNotices receives human-readable notices that must not mix with the JSON
// printed on standard output. Tests replace it.
var userNotices io.Writer = os.Stderr

// The recovery catalog may lack template metadata, so describe both runtimes.
const forkScope = "A restore cold-boots a new machine in the same project. It copies the root and data disks byte for byte, including application data and credentials such as tokens, private keys and user SSH keys. Android forks also copy device identifiers, signed-in accounts, keystore keys and ADB keys. Only platform identity is reset (machine-id, hostname, D-Bus machine-id, systemd random seed and SSH host keys). Memory and running processes are excluded."

// Also cover older control planes and malformed restore answers.
const forkDisclosureFallback = "Fork disclosure: the server sent no fork disclosure. " + forkScope

// forkRestoreAction reports whether a user action admits a fork.
func forkRestoreAction(action string) bool {
	return action == "snapshot-restore" || action == "publication-restore"
}

// forkDisclosureNotice renders the fork disclosure of a restore answer as one
// line of terminal-safe text.
func forkDisclosureNotice(data json.RawMessage) string {
	var body struct {
		ForkDisclosure *androidruntime.ForkDisclosure `json:"fork_disclosure"`
	}
	if json.Unmarshal(data, &body) != nil || body.ForkDisclosure == nil || body.ForkDisclosure.Version != 1 {
		return forkDisclosureFallback
	}
	summary := terminalText(body.ForkDisclosure.Summary)
	if strings.TrimSpace(summary) == "" {
		return forkDisclosureFallback
	}
	return "Fork disclosure: " + summary
}

// terminalText replaces control characters (C0 and C1, including ESC and
// CSI), format characters (bidirectional overrides, zero-width characters) and
// line/paragraph separators, so server text can neither drive the terminal nor
// reorder or split the line it is shown on.
func terminalText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, s)
}

func printForkDisclosure(action string, data json.RawMessage) {
	if forkRestoreAction(action) {
		fmt.Fprintln(userNotices, forkDisclosureNotice(data))
	}
}
