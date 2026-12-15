package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/androidops"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/userclient"
)

func isAndroidUserAction(action string) bool {
	return action == "android-install" || action == "android-operation"
}

// AndroidRefusalError is the CLI form of a typed pre-install refusal. The
// command prints the operation record first; this error carries the code.
type AndroidRefusalError struct{ Refusal androidops.InstallRefusal }

func (e *AndroidRefusalError) Error() string { return e.Refusal.Code + ": " + e.Refusal.Message }

// userAndroidCommand installs one committed APK upload through the typed
// Android actions (describe, then install bound to that incarnation), or reads
// one Android operation. A typed pre-install refusal prints the record and
// fails with its code, so scripts see apk_native_abi_unsupported, never a
// package-manager error.
func userAndroidCommand(args []string, out io.Writer) error {
	action := args[0]
	flags := flag.NewFlagSet("user "+action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	home, _ := os.UserHomeDir()
	origin := flags.String("origin", "", "control plane HTTPS origin")
	state := flags.String("state-dir", filepath.Join(home, ".shapebox"), "private user client state directory")
	ca := flags.String("ca-file", "", "custom CA PEM")
	dev := flags.Bool("dev-loopback", false, "allow literal loopback HTTP only")
	project := flags.String("project", "", "project ID")
	machine := flags.String("machine", "", "Android machine ID")
	transfer := flags.String("transfer-id", "", "committed APK upload (file-upload) for android-install")
	operation := flags.String("operation", "", "Android operation ID for android-operation")
	request := flags.String("request", "", "stable install request name; rerun with the same name and transfer to replay a lost admission")
	timeout := flags.Duration("timeout", 5*time.Minute, "bounded command duration, maximum 30m")
	interval := flags.Duration("interval", 2*time.Second, "operation poll interval 1s..30s")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 {
		return errors.New("invalid user command flags")
	}
	if *timeout < time.Second || *timeout > 30*time.Minute || *interval < time.Second || *interval > 30*time.Second {
		return errors.New("timeout must be 1s..30m and interval 1s..30s")
	}
	if action == "android-install" && (*transfer == "" || *operation != "" || !androidRequestName.MatchString(*request)) {
		return errors.New("android-install requires --transfer-id and --request NAME, and no --operation")
	}
	if action == "android-operation" && (*operation == "" || *transfer != "" || *request != "") {
		return errors.New("android-operation requires --operation and no --transfer-id or --request")
	}
	c, e := userclient.Open(userclient.Config{Origin: *origin, StateDirectory: *state, CAFile: *ca, DevLoopback: *dev})
	if e != nil {
		return e
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	admitted := machines.ExecRecord{ID: *operation}
	var installBinding *androidops.Binding
	if action == "android-install" {
		binding, e := androidDescribe(ctx, c, *project, *machine, *interval)
		if e != nil {
			return e
		}
		installBinding = &binding
		if admitted, e = androidAdmit(ctx, c, *project, *machine, userclient.AndroidActionInput{Key: androidInstallKey(*project, *machine, *transfer, *request), Action: "install", Binding: &binding, TransferID: *transfer}); e != nil {
			return fmt.Errorf("Android install admission unresolved; rerun android-install with the same --request and --transfer-id to replay it (never a new name): %w", e)
		}
	}
	raw, record, e := androidWait(ctx, c, *project, *machine, admitted, *interval)
	if e != nil {
		return e
	}
	return reportAndroid(out, raw, record, installBinding)
}

var androidRequestName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// androidInstallKey is the install's admission key. It is derived from the
// request name and the exact project, machine and upload, so a rerun after a
// lost reply replays the same admission instead of installing again. If the
// machine's incarnation changed in between, the server refuses the replay as a
// conflict; it never admits a second install under the same key.
func androidInstallKey(project, machine, transfer, request string) string {
	sum := sha256.Sum256([]byte("vmctl-android-install-v1\n" + project + "\n" + machine + "\n" + transfer + "\n" + request))
	return "vmctl-android-install-" + hex.EncodeToString(sum[:16])
}

// androidKey is a fresh expiring identity for the describe step, which is
// never replayed: exec-v2 identities become retirement-eligible once
// completed, so repeated installs do not permanently consume the project's
// bounded execution history (docs/exec-request-retention.md).
func androidKey() string {
	b := make([]byte, 16)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return fmt.Sprintf("exec-v2-%010d-%s", time.Now().Unix(), hex.EncodeToString(b))
}

var androidID = regexp.MustCompile(`^[a-f0-9]{32}$`)
var androidDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

func androidRecordMatches(r machines.ExecRecord, project, machine string) bool {
	return r.ProjectID == project && r.MachineID == machine && androidID.MatchString(r.ID) &&
		androidID.MatchString(r.StartOperationID) && androidDigest.MatchString(r.CommandSHA256)
}

func androidAdmit(ctx context.Context, c *userclient.Client, project, machine string, in userclient.AndroidActionInput) (machines.ExecRecord, error) {
	raw, e := c.AndroidAction(ctx, project, machine, in)
	if e != nil {
		return machines.ExecRecord{}, e
	}
	var admitted struct {
		Operation machines.ExecRecord `json:"operation"`
	}
	if json.Unmarshal(raw, &admitted) != nil || !androidRecordMatches(admitted.Operation, project, machine) {
		return machines.ExecRecord{}, errors.New("invalid Android action admission")
	}
	return admitted.Operation, nil
}

// androidWait polls one Android operation until it leaves pending. A lost
// read names the operation so it can be resolved with android-operation.
func androidWait(ctx context.Context, c *userclient.Client, project, machine string, admitted machines.ExecRecord, interval time.Duration) (json.RawMessage, machines.ExecRecord, error) {
	id := admitted.ID
	for {
		raw, e := c.AndroidOperation(ctx, project, machine, id)
		var r machines.ExecRecord
		if e != nil {
			return nil, r, fmt.Errorf("Android operation %s unresolved; read it with android-operation: %v", id, e)
		}
		if json.Unmarshal(raw, &r) != nil || r.ID != id || !androidRecordMatches(r, project, machine) ||
			(admitted.CommandSHA256 != "" && (admitted.CommandSHA256 != r.CommandSHA256 || admitted.StartOperationID != r.StartOperationID)) {
			return nil, r, fmt.Errorf("Android operation %s identity mismatch; read it with android-operation", id)
		}
		// A standalone operation read first learns the command from GET.
		admitted = r
		if r.Status != "pending" {
			return raw, r, nil
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, r, fmt.Errorf("Android operation %s still pending; read it with android-operation: %w", id, ctx.Err())
		case <-timer.C:
		}
	}
}

func androidDescribe(ctx context.Context, c *userclient.Client, project, machine string, interval time.Duration) (androidops.Binding, error) {
	admitted, e := androidAdmit(ctx, c, project, machine, userclient.AndroidActionInput{Key: androidKey(), Action: "describe"})
	if e != nil {
		return androidops.Binding{}, e
	}
	_, r, e := androidWait(ctx, c, project, machine, admitted, interval)
	if e != nil {
		return androidops.Binding{}, e
	}
	decoded, e := confirmedAndroid(r)
	if e != nil || decoded.Action != "describe" {
		return androidops.Binding{}, fmt.Errorf("Android describe %s did not confirm the runtime (%s)", r.ID, r.Status)
	}
	return decoded.Binding, nil
}

func confirmedAndroid(r machines.ExecRecord) (androidops.Result, error) {
	x := r.Result
	if r.Status != "completed" || x == nil || x.Version != 1 || x.Status != "completed" ||
		x.ExecID != r.ID || x.CommandSHA256 != r.CommandSHA256 || x.ErrorCode != "" ||
		x.ExitCode == nil || *x.ExitCode != 0 || x.TimedOut || x.Canceled || x.Truncated {
		return androidops.Result{}, androidops.ErrInvalid
	}
	result, err := androidops.DecodeObservation(x.Stdout, r.MachineID, r.ID)
	if err != nil || !reflect.DeepEqual(r.AndroidRefusal, androidops.RefusalOf(result)) {
		return androidops.Result{}, androidops.ErrInvalid
	}
	return result, nil
}

// Preserve the raw record for an unsuccessful operation. Never print an
// inconsistent success or refusal as a verified result.
func reportAndroid(out io.Writer, raw json.RawMessage, r machines.ExecRecord, installBinding *androidops.Binding) error {
	result, err := confirmedAndroid(r)
	if err != nil || (installBinding != nil && (result.Action != "install" || result.Binding != *installBinding)) {
		x := r.Result
		failed := x != nil && x.Status == "completed" && x.ExecID == r.ID && x.CommandSHA256 == r.CommandSHA256 &&
			(x.TimedOut || x.Truncated || x.Canceled || (x.ExitCode != nil && *x.ExitCode != 0))
		if r.AndroidRefusal == nil && (r.Status != "completed" || failed) {
			if e := printUserResult(out, raw); e != nil {
				return e
			}
		}
		return fmt.Errorf("Android operation %s outcome is not confirmed (%s); do not resubmit, read it again", r.ID, r.Status)
	}
	if e := printUserResult(out, raw); e != nil {
		return e
	}
	if r.AndroidRefusal != nil {
		return &AndroidRefusalError{*r.AndroidRefusal}
	}
	return nil
}
