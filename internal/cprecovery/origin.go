package cprecovery

import (
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// Compare the endpoints without resolving DNS or modifying the strings in
// the backup, receipt or configuration. Both must identify a usable origin.
func distinctRecoveryOrigins(source, target string) bool {
	a, ok := parseRecoveryOrigin(source)
	if !ok {
		return false
	}
	b, ok := parseRecoveryOrigin(target)
	return ok && a != b
}

type recoveryOrigin struct {
	scheme string
	host   string
	port   int
}

// Browsers can interpret numeric names as shortened, octal or hex IPv4.
// Accept only unambiguous addresses parsed by netip in that case.
var numericOriginEnd = regexp.MustCompile(`(^|\.)([0-9]+|0x[0-9a-f]*)$`)

func parseRecoveryOrigin(raw string) (recoveryOrigin, bool) {
	var zero recoveryOrigin
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" || u.Hostname() == "" || u.Path != "" ||
		u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") || strings.HasSuffix(u.Host, ":") {
		return zero, false
	}
	origin := recoveryOrigin{scheme: u.Scheme}
	switch u.Scheme {
	case "https":
		origin.port = 443
	case "http":
		origin.port = 80
	default:
		return zero, false
	}
	if port := u.Port(); port != "" {
		origin.port, err = strconv.Atoi(port)
		if err != nil || origin.port < 1 || origin.port > 65535 {
			return zero, false
		}
	}

	if strings.HasPrefix(u.Host, "[") {
		addr, err := netip.ParseAddr(u.Hostname())
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return zero, false
		}
		origin.host = addr.Unmap().String()
	} else {
		ascii, err := idna.Lookup.ToASCII(u.Hostname())
		if err != nil {
			return zero, false
		}
		origin.host = strings.TrimSuffix(strings.ToLower(ascii), ".")
		if origin.host == "" || strings.HasPrefix(origin.host, ".") || strings.HasSuffix(origin.host, ".") || strings.Contains(origin.host, "..") {
			return zero, false
		}
		if numericOriginEnd.MatchString(origin.host) {
			if addr, err := netip.ParseAddr(origin.host); err != nil || !addr.Is4() {
				return zero, false
			}
		}
	}
	return origin, true
}
