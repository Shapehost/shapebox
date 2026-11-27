package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ccycv/agents-cloud/internal/userclient"
)

// userNodeAdminCommand wraps the existing administrator node-revocation and the
// enrollment and certificate-recovery ticket cancellation APIs. All are
// naturally idempotent on the server, so no local request record is kept.
//
//	vmctl user node-revoke --node ID --confirm ID [--reason compromised|decommission|other]
//	vmctl user enrollment-ticket-cancel --ticket ID --reason issuance_reply_lost|withdrawn|compromised
//	vmctl user certificate-recovery-cancel --node ID --ticket ID --reason issuance_reply_lost|withdrawn|compromised
func userNodeAdminCommand(args []string, out io.Writer) error {
	action := args[0]
	f := flag.NewFlagSet("user "+action, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	origin := f.String("origin", "", "control plane HTTPS origin")
	home, _ := os.UserHomeDir()
	state := f.String("state-dir", filepath.Join(home, ".agents-cloud-user"), "private authenticated user profile")
	ca := f.String("ca-file", "", "custom TLS CA PEM")
	dev := f.Bool("dev-loopback", false, "allow explicit literal loopback HTTP for development")
	node := f.String("node", "", "node ID to revoke, or the node of the recovery ticket")
	confirm := f.String("confirm", "", "the same node ID again; revocation cannot be undone")
	ticket := f.String("ticket", "", "enrollment or certificate recovery ticket ID to cancel")
	reason := f.String("reason", "", "ticket cancel: issuance_reply_lost, withdrawn or compromised; node-revoke (optional): compromised, decommission or other")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 {
		return errors.New("invalid " + action + " flags")
	}
	switch action {
	case "node-revoke":
		if *node == "" || *confirm != *node || *ticket != "" || (*reason != "" && *reason != "compromised" && *reason != "decommission" && *reason != "other") {
			return errors.New("node-revoke requires --node ID and --confirm with the same ID, and takes an optional --reason compromised|decommission|other; revocation is permanent and has no un-revoke")
		}
	case "enrollment-ticket-cancel":
		if *ticket == "" || *reason == "" || *node != "" || *confirm != "" {
			return errors.New("enrollment-ticket-cancel requires --ticket ID and --reason issuance_reply_lost|withdrawn|compromised")
		}
	case "certificate-recovery-cancel":
		if *node == "" || *ticket == "" || *reason == "" || *confirm != "" {
			return errors.New("certificate-recovery-cancel requires --node ID, --ticket ID and --reason issuance_reply_lost|withdrawn|compromised")
		}
	default:
		return errors.New("unsupported node administration command")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, e := userclient.Open(userclient.Config{Origin: *origin, StateDirectory: *state, CAFile: *ca, DevLoopback: *dev})
	if e != nil {
		return e
	}
	defer c.Close()
	var result json.RawMessage
	switch action {
	case "node-revoke":
		result, e = c.RevokeNodeWithReason(ctx, *node, *reason)
	case "certificate-recovery-cancel":
		result, e = c.CancelCertificateRecovery(ctx, *node, *ticket, *reason)
	default:
		result, e = c.CancelEnrollment(ctx, *ticket, *reason)
	}
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(result)
}
