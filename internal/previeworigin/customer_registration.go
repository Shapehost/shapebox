package previeworigin

import (
	"strings"

	"golang.org/x/net/publicsuffix"
)

// registrationKey groups hosts by the label above the ICANN suffix. Private
// suffixes can separate browser sites within a single registration. This
// comparison cannot prove ownership or exclusive use of that registration.
func registrationKey(host string) (string, error) {
	u, err := canonical("https://" + host)
	if err != nil || u.Hostname() != host {
		return "", ErrInvalid
	}
	for candidate := host; ; {
		suffix, icann := publicsuffix.PublicSuffix(candidate)
		if icann {
			// Keep the original label even if walking past a private
			// suffix left only the ICANN suffix (github.io -> io).
			prefix, ok := strings.CutSuffix(host, "."+suffix)
			if !ok {
				return "", ErrInvalid
			}
			return host[strings.LastIndexByte(prefix, '.')+1:], nil
		}
		_, parent, ok := strings.Cut(candidate, ".")
		if !ok {
			// The compiled list does not recognize this top-level domain.
			return "", ErrInvalid
		}
		candidate = parent
	}
}

// CustomerRegistration returns the registration to reserve for a customer's
// preview subdomain. Pass an empty shared origin only when the operator has
// no shared preview base. Callers must independently verify domain control.
func CustomerRegistration(dashboard, shared, origin string) (string, error) {
	p, err := New(dashboard, origin)
	if err != nil {
		return "", err
	}
	return p.customerRegistration(shared)
}

// CheckCustomerReview checks registration separation and the reviewed browser
// site against the compiled suffix list. It does not verify control or approval.
func CheckCustomerReview(dashboard, shared, origin, reviewedSite string) error {
	p, err := New(dashboard, origin)
	if err != nil {
		return err
	}
	_, err = p.reviewedRegistration(shared, reviewedSite)
	return err
}

func (p Policy) reviewedRegistration(shared, reviewedSite string) (string, error) {
	site, err := previewSite(p.hostname)
	if err != nil || site != reviewedSite {
		return "", ErrInvalid
	}
	return p.customerRegistration(shared)
}

func (p Policy) customerRegistration(shared string) (string, error) {
	d, err := canonical(p.dashboard)
	if err != nil {
		return "", ErrInvalid
	}
	dashboardKey, err := registrationKey(d.Hostname())
	if err != nil {
		return "", err
	}
	key, err := registrationKey(p.hostname)
	if err != nil || key == dashboardKey || p.hostname == key {
		return "", ErrInvalid
	}
	if shared != "" {
		operator, err := New(p.dashboard, shared)
		if err != nil {
			return "", err
		}
		sharedKey, err := registrationKey(operator.hostname)
		if err != nil || sharedKey == key || sharedKey == dashboardKey {
			return "", ErrInvalid
		}
	}
	return key, nil
}
