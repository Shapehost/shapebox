// Command journal-config-summary reads a single systemd cat-config or
// systemctl show export from stdin. It never queries the host.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxBytes = 1 << 20
const maxLine = 16 << 10

type summary struct {
	Section    string         `json:"section"`
	Settings   map[string]any `json:"explicit_settings"`
	Overrides  int            `json:"reassignments"`
	Unreported int            `json:"other_assignments"`
}

var (
	invalid = errors.New("invalid or unsupported configuration export")
	keyName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*$`)
	size    = regexp.MustCompile(`^(0|[1-9][0-9]{0,18})[KMGTPE]?$`)
	period  = regexp.MustCompile(`^(0|[1-9][0-9]{0,14})(s|min|h|day|days|d|week|weeks|w)?$`)
)

// Preserve the reviewed spelling of quantities rather than approximating
// calendar units or treating a configured maximum as a guaranteed minimum.
func setting(section, key, value string) (any, bool, error) {
	if section == "Upload" {
		if key != "URL" {
			return nil, false, nil
		}
		return "present", true, nil
	}
	switch key {
	case "Storage":
		switch value {
		case "auto", "persistent", "volatile", "none":
			return value, true, nil
		}
	case "SystemMaxUse", "SystemKeepFree", "SystemMaxFileSize", "RuntimeMaxUse", "RuntimeKeepFree", "RuntimeMaxFileSize":
		if size.MatchString(value) {
			return value, true, nil
		}
	case "MaxRetentionSec", "MaxFileSec", "RateLimitIntervalSec":
		if period.MatchString(value) {
			return value, true, nil
		}
	case "SystemMaxFiles", "RuntimeMaxFiles", "RateLimitBurst":
		if n, err := strconv.ParseUint(value, 10, 32); err == nil && strconv.FormatUint(n, 10) == value {
			return n, true, nil
		}
	case "ForwardToSyslog":
		switch value {
		case "1", "true", "yes", "on":
			return true, true, nil
		case "0", "false", "no", "off":
			return false, true, nil
		}
	case "ForwardToSocket":
		return "present", true, nil
	default:
		return nil, false, nil
	}
	return nil, false, invalid
}

func readExport(input io.Reader) ([]string, error) {
	raw, err := io.ReadAll(io.LimitReader(input, maxBytes+1))
	if err != nil || len(raw) > maxBytes || !bytes.HasSuffix(raw, []byte("\n")) ||
		!utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return nil, invalid
	}
	lines := strings.Split(string(raw[:len(raw)-1]), "\n")
	for _, line := range lines {
		if len(line) > maxLine || strings.ContainsRune(line, '\r') {
			return nil, invalid
		}
	}
	return lines, nil
}

func inspect(input io.Reader, section string) (summary, error) {
	var empty summary
	if section != "Journal" && section != "Upload" {
		return empty, invalid
	}
	lines, err := readExport(input)
	if err != nil {
		return empty, err
	}
	out := summary{Section: section, Settings: map[string]any{}}
	seen := false
	for _, line := range lines {
		line = strings.Trim(line, " \t")
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if line == "["+section+"]" {
			seen = true
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		key, value = strings.Trim(key, " \t"), strings.Trim(value, " \t")
		if !seen || !ok || !keyName.MatchString(key) || strings.HasSuffix(value, "\\") {
			return empty, invalid
		}
		v, tracked, err := setting(section, key, value)
		if err != nil || (tracked && value == "") {
			return empty, invalid
		}
		if !tracked {
			out.Unreported++
			continue
		}
		if _, exists := out.Settings[key]; exists {
			out.Overrides++
		}
		out.Settings[key] = v
	}
	if !seen {
		return empty, invalid
	}
	return out, nil
}

func run(args []string, input io.Reader, output, diagnostic io.Writer) int {
	if len(args) != 1 || (args[0] != "Journal" && args[0] != "Upload" && args[0] != "Unit") {
		io.WriteString(diagnostic, "usage: journal-config-summary Journal|Upload|Unit < export\n")
		return 2
	}
	var s any
	var err error
	if args[0] == "Unit" {
		s, err = inspectUnit(input)
	} else {
		s, err = inspect(input, args[0])
	}
	if err != nil {
		io.WriteString(diagnostic, "invalid or unsupported configuration export\n")
		return 2
	}
	if json.NewEncoder(output).Encode(s) != nil {
		io.WriteString(diagnostic, "summary write failed\n")
		return 2
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
