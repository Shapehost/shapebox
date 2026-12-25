package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/shapehost/shapebox/internal/previeworigin"
)

// Use the deployed policy and its compiled suffix list directly. Never echo
// untrusted origin strings or fall through to config or database startup.
func previewOriginsCommand(args []string, out io.Writer) error {
	usage := errors.New("usage: shapebox diagnostics preview-origins --dashboard HTTPS_ORIGIN --base HTTPS_ORIGIN [--customer [--shared HTTPS_ORIGIN]]")
	flags := flag.NewFlagSet("preview-origins", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var dashboard, base, shared string
	var customer bool
	once := func(target *string) func(string) error {
		return func(value string) error {
			if *target != "" || value == "" {
				return usage
			}
			*target = value
			return nil
		}
	}
	flags.Func("dashboard", "dashboard HTTPS origin", once(&dashboard))
	flags.Func("base", "preview base HTTPS origin", once(&base))
	flags.BoolFunc("customer", "check a customer-owned preview subdomain", func(value string) error {
		if customer || value != "true" {
			return usage
		}
		customer = true
		return nil
	})
	flags.Func("shared", "existing shared preview HTTPS origin", once(&shared))
	if flags.Parse(args) != nil || flags.NArg() != 0 || dashboard == "" || base == "" || (shared != "" && !customer) {
		return usage
	}
	p, err := previeworigin.New(dashboard, base)
	if err != nil {
		return errors.New(previeworigin.RejectionHint(err))
	}
	result := "Dashboard and preview origins pass the site separation check."
	if customer {
		if _, err := previeworigin.CustomerRegistration(dashboard, shared, base); err != nil {
			return errors.New("customer previews require a subdomain under a separate registration. Check the dashboard and any shared preview origin")
		}
		result = "Customer preview origins pass the site and registration separation checks."
	}
	tenant := "Preview hosts share a browser site. Review tenant cookie isolation before deployment."
	if p.BaseIsPublicSuffix() {
		tenant = "The compiled Public Suffix List places each preview host on its own site. Check browser support before deployment."
	}
	_, err = fmt.Fprintln(out, result, tenant, "DNS, ownership and TLS remain unchecked.")
	return err
}
