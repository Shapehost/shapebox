package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/guestfilestream"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/localhelper"
)

const fileStreamRepairUsage = "file-stream-repair requires helper-config, operation and command-sha; a repair also needs transfer, kind and repair-id (entry optional, dry-run optional)"

// fileStreamRepairInput parses the operator's flags into the exact request.
// Without --transfer it is a read-only diagnosis. With it, the target must
// be a repair-kind fault (guestfilestream.Repairable), named exactly as the
// diagnosis reported it; --entry "" moves the whole transfer.
func fileStreamRepairInput(args []string) (string, hostruntime.FileStreamRepairRequest, error) {
	var zero hostruntime.FileStreamRepairRequest
	flags := flag.NewFlagSet("file-stream-repair", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	config := flags.String("helper-config", "", "trusted helper config")
	operation := flags.String("operation", "", "exact start operation of the running machine")
	command := flags.String("command-sha", "", "exact start command hash")
	transfer := flags.String("transfer", "", "transfer ID the diagnosis named")
	entry := flags.String("entry", "", "entry the diagnosis named; empty moves the whole transfer")
	kind := flags.String("kind", "", "repair-kind fault the diagnosis named")
	repair := flags.String("repair-id", "", "stable explicit repair ID (32 hex)")
	dryRun := flags.Bool("dry-run", false, "report the move without making it")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *config == "" || *operation == "" || *command == "" {
		return "", zero, errors.New(fileStreamRepairUsage)
	}
	q := hostruntime.FileStreamRepairRequest{OperationID: *operation, CommandSHA256: *command, Repair: guestfilestream.RepairRequest{Version: guestfilestream.RepairVersion}}
	if *transfer == "" {
		if *entry != "" || *kind != "" || *repair != "" || *dryRun {
			return "", zero, errors.New("a diagnosis takes no transfer, entry, kind, repair-id or dry-run")
		}
	} else {
		if *kind != "" && !guestfilestream.Repairable(*kind) {
			return "", zero, fmt.Errorf("fault kind %q is not repair-kind; held faults clear through release or the sweep", *kind)
		}
		q.Repair.RepairID, q.Repair.DryRun = *repair, *dryRun
		q.Repair.Target = &guestfilestream.JournalFault{TransferID: *transfer, Entry: *entry, Kind: *kind}
	}
	if !q.Valid() {
		return "", zero, errors.New("invalid exact repair identity: " + fileStreamRepairUsage)
	}
	return *config, q, nil
}

func fileStreamRepair(args []string, out io.Writer) error {
	config, input, e := fileStreamRepairInput(args)
	if e != nil {
		return e
	}
	if os.Geteuid() != 0 {
		return errors.New("guest file-stream repair is a local root operator action")
	}
	cfg, e := localhelper.LoadConfig(config)
	if e != nil {
		return errors.New("trusted helper configuration rejected")
	}
	path := localhelper.OperatorRecoverySocket(cfg)
	st, e := os.Lstat(path)
	if e != nil {
		return errors.New("operator socket unavailable")
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0600 {
		return errors.New("operator socket identity rejected")
	}
	report, e := postFileStreamRepair(path, input)
	if e != nil {
		return e
	}
	if e = json.NewEncoder(out).Encode(report); e != nil {
		return e
	}
	return fileStreamRepairOutcome(input, report)
}

func postFileStreamRepair(path string, input hostruntime.FileStreamRepairRequest) (guestfilestream.RepairReport, error) {
	var report guestfilestream.RepairReport
	raw, e := json.Marshal(input)
	if e != nil {
		return report, e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}
	defer transport.CloseIdleConnections()
	request, e := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost"+localhelper.OperatorFileStreamRepairPath, bytes.NewReader(raw))
	if e != nil {
		return report, e
	}
	request.Header.Set("Content-Type", "application/json")
	response, e := (&http.Client{Transport: transport, Timeout: 35 * time.Second}).Do(request)
	if e != nil {
		return report, errors.New("repair response unavailable; diagnose again, then retry the same repair ID")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return report, errors.New("repair did not return a report; the machine must be running under this exact start operation")
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 65537))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&report) != nil || decoder.Decode(&struct{}{}) != io.EOF || !report.ValidFor(input.Repair) {
		return guestfilestream.RepairReport{}, errors.New("invalid repair report")
	}
	return report, nil
}

// fileStreamRepairOutcome fails a refused repair, and a repair that did not
// report its move as applied, after the report is printed.
func fileStreamRepairOutcome(input hostruntime.FileStreamRepairRequest, report guestfilestream.RepairReport) error {
	if report.Refusal != "" {
		return fmt.Errorf("repair refused: %s", report.Refusal)
	}
	if input.Repair.Target != nil && !input.Repair.DryRun && !report.Applied {
		return errors.New("repair not applied")
	}
	return nil
}
