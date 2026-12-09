package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/nodepki"
)

// nodeTrustStage is the node-local trust command (OPS-05 K3, owner decision
// 2026-12-05 K4 Q4: a new node CA reaches a node only through a node-local
// operator command). Run it as root on the node:
//
//	shapebox node trust-stage --node-ca-file F --state-dir S --step stage --ca-cert NEW.pem
//	shapebox node trust-stage --node-ca-file F --state-dir S --step demote|drop --spki-sha256 H
//	shapebox node trust-stage --node-ca-file F --state-dir S --step unstage
//
// Without --apply it prints the plan, including to_sha256, and writes
// nothing. With --apply --to-sha256 H it writes the plan whose to_sha256 is
// H, and nothing else. The node agent binds the new set at its next start.
func nodeTrustStage(args []string, out io.Writer) error {
	f := flag.NewFlagSet("node trust-stage", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	file := f.String("node-ca-file", "", "the node's node-ca.pem on the host (installed node: /etc/agents-cloud-services/node-ca.pem)")
	stateDir := f.String("state-dir", "", "the node agent state directory on the host (installed node: DATA_DIR/service-agent)")
	step := f.String("step", "", "stage, demote, drop or unstage")
	caCert := f.String("ca-cert", "", "public certificate PEM of the CA to stage")
	spki := f.String("spki-sha256", "", "SPKI SHA-256 of the member to demote or drop, as the plan or node_ca_trust report shows it")
	apply := f.Bool("apply", false, "write the plan")
	toSHA := f.String("to-sha256", "", "with --apply: the plan's to_sha256")
	if f.Parse(args) != nil || f.NArg() != 0 {
		return errors.New("usage: shapebox node trust-stage --node-ca-file FILE --state-dir DIR --step stage|demote|drop|unstage [--ca-cert FILE | --spki-sha256 H] [--apply --to-sha256 H]")
	}
	if *file == "" || *stateDir == "" {
		return errors.New("node trust-stage requires --node-ca-file and --state-dir")
	}
	req := nodeclient.TrustStageRequest{NodeCAFile: *file, StateDirectory: *stateDir, Step: *step, SPKISHA256: *spki, Now: time.Now()}
	switch *step {
	case nodepki.NodeTrustStepStage:
		if *caCert == "" || *spki != "" {
			return errors.New("node trust-stage --step stage requires --ca-cert and takes no --spki-sha256")
		}
		raw, err := readBounded(*caCert, nodepki.MaxPEMBytes)
		if err != nil {
			return errors.New("cannot read the CA certificate")
		}
		req.CAPEM = raw
	case nodepki.NodeTrustStepDemote, nodepki.NodeTrustStepDrop:
		if *spki == "" || *caCert != "" {
			return errors.New("node trust-stage --step " + *step + " requires --spki-sha256 and takes no --ca-cert")
		}
	case nodepki.NodeTrustStepUnstage:
		if *spki != "" || *caCert != "" {
			return errors.New("node trust-stage --step unstage takes no --ca-cert or --spki-sha256")
		}
	default:
		return errors.New("node trust-stage --step must be stage, demote, drop or unstage")
	}
	if *apply != (*toSHA != "") {
		return errors.New("node trust-stage: --apply and --to-sha256 go together")
	}
	var plan nodeclient.TrustStagePlan
	var err error
	if *apply {
		plan, err = nodeclient.TrustStageApply(req, *toSHA)
	} else {
		plan, err = nodeclient.TrustStagePlanFor(req)
	}
	if err != nil {
		return err
	}
	result := struct {
		nodeclient.TrustStagePlan
		Applied bool   `json:"applied"`
		Next    string `json:"next"`
	}{TrustStagePlan: plan, Applied: *apply}
	switch {
	case !*apply:
		result.Next = "review the plan, then run again with --apply --to-sha256 " + plan.ToSHA256
	default:
		result.Next = "restart the node agent (systemctl restart agents-cloud-node.service); it binds the new set at start and reports it as node_ca_trust in its next heartbeat"
	}
	return json.NewEncoder(out).Encode(result)
}
