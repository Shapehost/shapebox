package main

import (
	"fmt"
	"io"

	"github.com/ccycv/agents-cloud/internal/nodeclient"
)

// reportPublicationRestoreFailures keeps the per-pass line the A6 runbook
// watches and adds the typed cause (SNP-56 (b)) once per operation and class:
// only the first consecutive failure of a class is printed. Each line holds
// only the operation ID, a closed class, the attempt and the retry delay;
// never error text, object keys or backend settings.
func reportPublicationRestoreFailures(w io.Writer, failures []nodeclient.PublicationRestoreFailure) {
	fmt.Fprintln(w, "Publication restore incomplete; retaining exact import identity and reservations")
	for _, f := range failures {
		if f.Attempt == 1 {
			fmt.Fprintln(w, "Publication restore failed:", f.String())
		}
	}
}
