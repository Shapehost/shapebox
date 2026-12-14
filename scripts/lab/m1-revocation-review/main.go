// Command m1-revocation-review checks private R4 observer evidence on stdin.
// It neither contacts a host nor performs a service or revocation action.
package main

import (
	"fmt"
	"os"

	"github.com/shapehost/shapebox/scripts/lab/m1review"
)

func main() {
	passed := len(os.Args) == 1 && m1review.ReviewEvidence(os.Stdin)
	if _, err := fmt.Printf(`{"scope":"r4_observation","passed":%t}`+"\n", passed); err != nil || !passed {
		os.Exit(1)
	}
}
