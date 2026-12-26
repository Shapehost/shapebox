package main

import (
	"fmt"
	"io"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

// reportPublicationRestoreFailures keeps the per-pass line the A6 runbook
// watches and adds the typed cause (SNP-56 (b)) once per operation and class:
// only the first consecutive failure of a class is printed. Each line holds
// only the operation ID, a closed class, the attempt and the retry delay;
// never error text, object keys or backend settings. When the control plane
// confirms a matching terminal failure (SNP-56 (a)), one
// more line says so; the release then follows through the abort path.
func reportPublicationRestoreFailures(w io.Writer, failures []nodeclient.PublicationRestoreFailure) {
	fmt.Fprintln(w, "Publication restore incomplete; retaining exact import identity and reservations")
	for _, f := range failures {
		if f.Attempt == 1 {
			fmt.Fprintln(w, "Publication restore failed:", f.String())
		}
		reportPublicationRestoreTerminal(w, f)
	}
}

func reportPublicationRestoreTerminal(w io.Writer, f nodeclient.PublicationRestoreFailure) {
	if f.Terminal {
		fmt.Fprintf(w, "Publication restore failed terminally; releasing through abort: %s counted=%d\n", f.String(), f.Counted)
	}
}
