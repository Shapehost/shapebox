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
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/userclient"
)

var caSHA256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// errNodesNotReady is what shapebox prints for the server's typed
// nodes_not_ready refusal.
var errNodesNotReady = errors.New("node-ca-rotation cutover refused: a non-revoked node does not report the successor CA as trusted; shapebox user node-ca-rotation status lists the laggards; stage the CA on them (shapebox node trust-stage) or name them with --exclude; see docs/operator/nodes.md#node-ca-rotation")

// nodeIDPattern is a node ID: 32 lowercase hex characters.
var nodeIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// stringList is a repeatable string flag.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

// userNodeCARotationCommand wraps the node CA rotation API (OPS-05 K2b,
// docs/design/authority-key-rotation.md §2.7). Administrators only.
//
//	shapebox user node-ca-rotation status
//	shapebox user node-ca-rotation stage --verify-ca-sha256 H
//	shapebox user node-ca-rotation retire --ca-cert FILE --confirm H
//	shapebox user node-ca-rotation cutover --from-ca-sha256 H1 --to-ca-sha256 H2 [--exclude NODE]...
//
// stage, cutover and retire are compare-and-set on the server and repeat
// safely.
func userNodeCARotationCommand(args []string, out io.Writer) error {
	if len(args) < 2 {
		return errors.New("usage: shapebox user node-ca-rotation status|stage|retire|cutover [flags]")
	}
	action := args[1]
	f := flag.NewFlagSet("user node-ca-rotation "+action, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	origin := f.String("origin", "", "control plane HTTPS origin")
	home, _ := os.UserHomeDir()
	state := f.String("state-dir", filepath.Join(home, ".shapebox"), "private authenticated user profile")
	ca := f.String("ca-file", "", "custom TLS CA PEM")
	dev := f.Bool("dev-loopback", false, "allow explicit literal loopback HTTP for development")
	verify := f.String("verify-ca-sha256", "", "SHA-256 of the DER of the loaded verify-only node CA certificate")
	retireCert := f.String("ca-cert", "", "public certificate PEM of the node CA to retire")
	confirm := f.String("confirm", "", "SHA-256 of the DER of the node CA to retire; retirement cannot be undone")
	fromCA := f.String("from-ca-sha256", "", "SHA-256 of the DER of the rotation's source CA (cutover)")
	toCA := f.String("to-ca-sha256", "", "SHA-256 of the DER of the rotation's successor CA (cutover)")
	var exclude stringList
	f.Var(&exclude, "exclude", "node ID the cut-over excludes as an accepted loss (repeatable)")
	if f.Parse(args[2:]) != nil || f.NArg() != 0 {
		return errors.New("invalid node-ca-rotation " + action + " flags")
	}
	var caPEM []byte
	cutoverFlags := *fromCA != "" || *toCA != "" || len(exclude) > 0
	switch action {
	case "status":
		if *verify != "" || *retireCert != "" || *confirm != "" || cutoverFlags {
			return errors.New("node-ca-rotation " + action + " takes no rotation flags")
		}
	case "cutover":
		if *verify != "" || *retireCert != "" || *confirm != "" {
			return errors.New("node-ca-rotation cutover takes only --from-ca-sha256, --to-ca-sha256 and --exclude")
		}
		if !caSHA256Pattern.MatchString(*fromCA) || !caSHA256Pattern.MatchString(*toCA) || *fromCA == *toCA {
			return errors.New("node-ca-rotation cutover requires --from-ca-sha256 and --to-ca-sha256, two different values of 64 lowercase hex characters, as status shows them")
		}
		seen := map[string]bool{}
		for _, n := range exclude {
			if !nodeIDPattern.MatchString(n) || seen[n] {
				return errors.New("node-ca-rotation cutover --exclude takes distinct node IDs of 32 lowercase hex characters")
			}
			seen[n] = true
		}
	case "stage":
		if !caSHA256Pattern.MatchString(*verify) || *retireCert != "" || *confirm != "" || cutoverFlags {
			return errors.New("node-ca-rotation stage requires --verify-ca-sha256 with 64 lowercase hex characters")
		}
	case "retire":
		if *retireCert == "" || *verify != "" || !caSHA256Pattern.MatchString(*confirm) || cutoverFlags {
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
		result, e = c.CutOverNodeCA(ctx, *fromCA, *toCA, exclude)
	}
	var api *userclient.APIError
	if errors.As(e, &api) && api.Code == "nodes_not_ready" {
		return errNodesNotReady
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
