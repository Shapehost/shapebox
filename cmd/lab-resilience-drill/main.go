// Command lab-resilience-drill prints the M7-02 drill catalog, emits an
// empty evidence-record template, validates records and compares modern
// rollback evidence. It never injects faults or contacts a host.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/shapehost/shapebox/internal/resiliencedrill"
)

const usage = "usage: lab-resilience-drill catalog | template DRILL_ID | validate RECORD_FILE|- | review-upgrade-rollback FILE|-"

func main() {
	if e := run(os.Args[1:], os.Stdin, os.Stdout); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
}

func run(args []string, in io.Reader, out io.Writer) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	switch {
	case len(args) == 1 && args[0] == "catalog":
		return enc.Encode(resiliencedrill.Catalog())
	case len(args) == 2 && args[0] == "template":
		d, ok := resiliencedrill.Lookup(args[1])
		if !ok {
			return errors.New("unknown drill")
		}
		// Empty values deliberately fail validation until filled in.
		r := resiliencedrill.Record{Version: 1, DrillID: d.ID, Observations: map[string]string{}, Deviations: []string{}}
		if d.ID == "m7-network-partition" {
			r.Partition = &resiliencedrill.NetworkPartition{}
		}
		if d.ID == "m7-object-store-outage" {
			r.ObjectStoreOutage = &resiliencedrill.ObjectStoreOutage{}
		}
		for _, e := range d.RequiredEvidence() {
			r.Observations[e.Key] = ""
		}
		return enc.Encode(r)
	case len(args) == 2 && (args[0] == "validate" || args[0] == "review-upgrade-rollback"):
		src := in
		if args[1] != "-" {
			f, e := os.Open(args[1])
			if e != nil {
				return errors.New("cannot open record")
			}
			defer f.Close()
			src = f
		}
		if args[0] == "review-upgrade-rollback" {
			return reviewUpgradeRollback(src, out)
		}
		r, e := resiliencedrill.DecodeRecord(src)
		if e != nil {
			return e
		}
		if e = resiliencedrill.ValidateRecord(r); e != nil {
			return e
		}
		return enc.Encode(map[string]string{"drill_id": r.DrillID, "verdict": r.Verdict, "status": "valid"})
	}
	return errors.New(usage)
}
