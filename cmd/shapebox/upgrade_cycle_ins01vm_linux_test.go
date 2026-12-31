//go:build linux && integration && ins01vm && ins01cycle

package main

import "flag"

func init() {
	flag.StringVar(&ins01CycleApproval, "ins01-cycle", "", "Approve one disposable fixture with inspect-v1,<source commit>,<agent SHA-256>")
}
