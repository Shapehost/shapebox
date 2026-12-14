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
	usage := errors.New("usage: shapebox diagnostics preview-origins --dashboard HTTPS_ORIGIN --base HTTPS_ORIGIN")
	flags := flag.NewFlagSet("preview-origins", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var dashboard, base string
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
	if flags.Parse(args) != nil || flags.NArg() != 0 || dashboard == "" || base == "" {
		return usage
	}
	p, err := previeworigin.New(dashboard, base)
	if err != nil {
		return errors.New(previeworigin.RejectionHint(err))
	}
	tenant := "Preview hosts share a browser site. Review tenant cookie isolation before deployment."
	if p.BaseIsPublicSuffix() {
		tenant = "The compiled Public Suffix List places each preview host on its own site. Check browser support before deployment."
	}
	_, err = fmt.Fprintln(out, "Dashboard and preview origins pass the site separation check.", tenant, "DNS, ownership and TLS remain unchecked.")
	return err
}
