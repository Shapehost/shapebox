package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
)

var (
	holderIDPattern        = regexp.MustCompile(`^[0-9a-f]{32}$`)
	holderBackendIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

// userPublicationHolderCommand wraps the publication credential holder API
// (SNP-06/SNP-13 S1, docs/design/publication-credential-holders.md §3.1).
// Administrators only. The records are the authority for which node holds
// which bucket credential; in this slice they change no collector selection.
//
//	shapebox user publication-holder list [--node ID] [--rotation-due] [--after CURSOR]
//	shapebox user publication-holder grant --node ID --role publisher|collector
//	    [--backend-id ID --backend-config-sha256 H --backend-scope local|independent_unqualified]
//	shapebox user publication-holder revoke --holder ID --confirm ID
//	shapebox user publication-holder rotated --holder ID --confirm ID
//
// grant, revoke and rotated repeat safely: a repeat reports "replayed": true.
// rotated (S5) records that the bucket credential behind a revoked node's row
// was rotated at the provider; it refuses a node that is not revoked
// (409 node_not_revoked). list --rotation-due shows the rows still due.
func userPublicationHolderCommand(args []string, out io.Writer) error {
	if len(args) < 2 {
		return errors.New("usage: shapebox user publication-holder list|grant|revoke|rotated [flags]")
	}
	action := args[1]
	f := flag.NewFlagSet("user publication-holder "+action, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	origin := f.String("origin", "", "control plane HTTPS origin")
	home, _ := os.UserHomeDir()
	state := f.String("state-dir", filepath.Join(home, ".shapebox"), "private authenticated user profile")
	ca := f.String("ca-file", "", "custom TLS CA PEM")
	dev := f.Bool("dev-loopback", false, "allow explicit literal loopback HTTP for development")
	node := f.String("node", "", "node ID (grant; optional filter for list)")
	role := f.String("role", "", "publisher or collector (grant)")
	backendID := f.String("backend-id", "", "destination ID (grant; default: the control plane's destination)")
	backendConfig := f.String("backend-config-sha256", "", "destination config SHA-256 (grant, with --backend-id)")
	backendScope := f.String("backend-scope", "", "local or independent_unqualified (grant, with --backend-id)")
	holder := f.String("holder", "", "holder ID to withdraw (revoke) or mark rotated (rotated)")
	confirm := f.String("confirm", "", "the same holder ID again (revoke, rotated)")
	rotationDue := f.Bool("rotation-due", false, "only rows of revoked nodes whose credential is not recorded as rotated (list)")
	var after string
	if action == "list" {
		f.Func("after", "next cursor from the previous holder page", func(value string) error {
			if after != "" || !userclient.ValidPublicationHolderCursor(value) {
				return errors.New("invalid or repeated holder cursor")
			}
			after = value
			return nil
		})
	}
	if f.Parse(args[2:]) != nil || f.NArg() != 0 {
		return errors.New("invalid publication-holder " + action + " flags")
	}
	backendFlags := *backendID != "" || *backendConfig != "" || *backendScope != ""
	var backend *machines.PublicationBackend
	switch action {
	case "list":
		if *role != "" || backendFlags || *holder != "" || *confirm != "" {
			return errors.New("publication-holder list takes only --node, --rotation-due and --after")
		}
	case "grant":
		if *node == "" || (*role != machines.PublicationRolePublisher && *role != machines.PublicationRoleCollector) || *holder != "" || *confirm != "" || *rotationDue {
			return errors.New("publication-holder grant requires --node ID and --role publisher|collector")
		}
		if backendFlags {
			if !holderBackendIDPattern.MatchString(*backendID) || !caSHA256Pattern.MatchString(*backendConfig) || (*backendScope != "local" && *backendScope != "independent_unqualified") {
				return errors.New("publication-holder grant needs all of --backend-id, --backend-config-sha256 (64 lowercase hex) and --backend-scope local|independent_unqualified, or none of them")
			}
			backend = &machines.PublicationBackend{ID: *backendID, ConfigSHA256: *backendConfig, Scope: *backendScope}
		}
	case "revoke", "rotated":
		if !holderIDPattern.MatchString(*holder) || *confirm != *holder || *node != "" || *role != "" || backendFlags || *rotationDue {
			return errors.New("publication-holder " + action + " requires --holder ID and --confirm with the same ID")
		}
	default:
		return errors.New("unsupported publication-holder command")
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
	case "list":
		result, e = c.PublicationHoldersPage(ctx, *node, *rotationDue, after)
	case "grant":
		result, e = c.GrantPublicationHolder(ctx, *node, *role, backend)
	case "rotated":
		result, e = c.RotatedPublicationHolder(ctx, *holder)
	default:
		result, e = c.RevokePublicationHolder(ctx, *holder)
	}
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(result)
}
