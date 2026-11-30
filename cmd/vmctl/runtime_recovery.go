package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/localhelper"
)

func runtimeRecovery(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("runtime-recover", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	config := flags.String("helper-config", "", "trusted helper config")
	operation := flags.String("operation", "", "exact original start operation")
	command := flags.String("command-sha", "", "exact original command hash")
	recovery := flags.String("recovery-id", "", "stable explicit recovery operation")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *config == "" || *operation == "" || *command == "" || *recovery == "" {
		return errors.New("runtime-recover requires helper-config, operation, command-sha and recovery-id")
	}
	if os.Geteuid() != 0 {
		return errors.New("runtime recovery is a local root operator action")
	}
	cfg, e := localhelper.LoadConfig(*config)
	if e != nil {
		return errors.New("trusted helper configuration rejected")
	}
	path := localhelper.OperatorRecoverySocket(cfg)
	st, e := os.Lstat(path)
	if e != nil {
		return errors.New("operator recovery socket unavailable")
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0600 {
		return errors.New("operator recovery socket identity rejected")
	}
	input := hostruntime.RecoveryRequest{OperationID: *operation, CommandSHA256: *command, RecoveryID: *recovery}
	if !input.Valid() {
		return errors.New("invalid exact recovery identity")
	}
	raw, e := json.Marshal(input)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}
	defer transport.CloseIdleConnections()
	request, e := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/v1/operator/runtime-recover", bytes.NewReader(raw))
	if e != nil {
		return e
	}
	request.Header.Set("Content-Type", "application/json")
	response, e := (&http.Client{Transport: transport, Timeout: 30 * time.Second}).Do(request)
	if e != nil {
		return errors.New("recovery response unavailable; inspect or retry the same recovery identity")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusConflict {
		// N3, LNX-19 (draft): name a discard, which needs no retry here.
		body, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		if strings.TrimSpace(string(body)) == localhelper.OperatorRecoveryStartIntentDiscarded {
			return errors.New(localhelper.OperatorRecoveryStartIntentDiscarded)
		}
	}
	if response.StatusCode != 200 {
		return errors.New("recovery did not return a receipt; inspect journals or retry the same recovery identity")
	}
	var receipt hostruntime.RecoveryReceipt
	decoder := json.NewDecoder(io.LimitReader(response.Body, 32769))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&receipt) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return errors.New("invalid recovery receipt")
	}
	// Final validation includes exact requested identities; a lost response never
	// authorizes a new recovery identity or an automatic cold start.
	if !receipt.Valid() || receipt.OperationID != input.OperationID || receipt.CommandSHA256 != input.CommandSHA256 || receipt.RecoveryID != input.RecoveryID || !receipt.CleanupVerified || !receipt.DisksPreserved {
		return errors.New("recovery receipt binding rejected")
	}
	return json.NewEncoder(out).Encode(receipt)
}
