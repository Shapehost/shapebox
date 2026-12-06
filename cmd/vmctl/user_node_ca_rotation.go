package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/ccycv/agents-cloud/internal/nodepki"
	"github.com/ccycv/agents-cloud/internal/userclient"
)

var caSHA256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// errCutoverUnavailable is what vmctl prints for the server's typed
// cutover_unavailable refusal.
var errCutoverUnavailable = errors.New("node-ca-rotation cutover is not available until OPS-05 K3 (node trust-set report) and the laggard policy (Q7) are built; see docs/operator/nodes.md#node-ca-rotation")

// userNodeCARotationCommand wraps the node CA rotation API (OPS-05 K2b,
// docs/design/authority-key-rotation.md §2.7). Administrators only.
//
//	vmctl user node-ca-rotation status
//	vmctl user node-ca-rotation stage --verify-ca-sha256 H
//	vmctl user node-ca-rotation retire --ca-cert FILE --confirm H
//	vmctl user node-ca-rotation cutover     (refused: needs K3)
//
// stage and retire are compare-and-set on the server and repeat safely.
func userNodeCARotationCommand(args []string, out io.Writer) error {
	if len(args) < 2 {
		return errors.New("usage: vmctl user node-ca-rotation status|stage|retire|cutover [flags]")
	}
	action := args[1]
	f := flag.NewFlagSet("user node-ca-rotation "+action, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	origin := f.String("origin", "", "control plane HTTPS origin")
	home, _ := os.UserHomeDir()
	state := f.String("state-dir", filepath.Join(home, ".agents-cloud-user"), "private authenticated user profile")
	ca := f.String("ca-file", "", "custom TLS CA PEM")
	dev := f.Bool("dev-loopback", false, "allow explicit literal loopback HTTP for development")
	verify := f.String("verify-ca-sha256", "", "SHA-256 of the DER of the loaded verify-only node CA certificate")
	retireCert := f.String("ca-cert", "", "public certificate PEM of the node CA to retire")
	confirm := f.String("confirm", "", "SHA-256 of the DER of the node CA to retire; retirement cannot be undone")
	if f.Parse(args[2:]) != nil || f.NArg() != 0 {
		return errors.New("invalid node-ca-rotation " + action + " flags")
	}
	var caPEM []byte
	switch action {
	case "status", "cutover":
		if *verify != "" || *retireCert != "" || *confirm != "" {
			return errors.New("node-ca-rotation " + action + " takes no rotation flags")
		}
	case "stage":
		if !caSHA256Pattern.MatchString(*verify) || *retireCert != "" || *confirm != "" {
			return errors.New("node-ca-rotation stage requires --verify-ca-sha256 with 64 lowercase hex characters")
		}
	case "retire":
		if *retireCert == "" || *verify != "" || !caSHA256Pattern.MatchString(*confirm) {
			return errors.New("node-ca-rotation retire requires --ca-cert FILE and --confirm with the certificate's DER SHA-256; retirement is permanent")
		}
		raw, e := readBounded(*retireCert, nodepki.MaxPEMBytes)
		if e != nil {
			return errors.New("cannot read node CA certificate")
		}
		cert, e := nodepki.ParseCA(raw)
		if e != nil {
			return errors.New("invalid node CA certificate")
		}
		id, e := nodepki.IdentityOf(cert)
		if e != nil || hex.EncodeToString(id.CertSHA256[:]) != *confirm {
			return errors.New("--confirm does not match the node CA certificate's DER SHA-256")
		}
		caPEM = raw
	default:
		return errors.New("unsupported node-ca-rotation command")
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
	case "status":
		result, e = c.NodeCARotationStatus(ctx)
	case "stage":
		result, e = c.StageNodeCA(ctx, *verify)
	case "retire":
		result, e = c.RetireNodeCA(ctx, caPEM)
	default:
		result, e = c.CutOverNodeCA(ctx)
	}
	var api *userclient.APIError
	if errors.As(e, &api) && api.Code == "cutover_unavailable" {
		return errCutoverUnavailable
	}
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(result)
}

func readBounded(path string, limit int) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if e != nil || len(raw) > limit {
		return nil, errors.New("file exceeds bound")
	}
	return raw, nil
}
