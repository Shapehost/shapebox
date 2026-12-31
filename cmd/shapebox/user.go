package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/userclient"
)

func userCommand(args []string, out io.Writer) error { return userCommandInput(args, os.Stdin, out) }
func userCommandInput(args []string, input io.Reader, out io.Writer) error {
	if len(args) > 0 && args[0] == "teardown-approve" {
		return userTeardownApprovalCommand(args[1:], out)
	}
	if len(args) > 0 && args[0] == "node-upgrade-authorize" {
		return userUpgradeAuthorizeCommand(args[1:], out)
	}
	if len(args) > 0 && args[0] == "upgrade-coordinate" {
		return userUpgradeOperatorCommand(args[1:], out)
	}
	if len(args) > 0 && transitionUserCommand(args[0]) {
		return userCheckpointTransitionCommand(args, out)
	}
	if len(args) > 0 && (args[0] == "checkpoint-resume-dispose" || args[0] == "checkpoint-resume-disposal") {
		return userCheckpointDisposalCommand(args, out)
	}
	if len(args) > 0 && args[0] == "checkpoint-ordinary-resume-recovery-repair" {
		return userCheckpointOrdinaryRecoveryRepairCommand(args, out)
	}
	if len(args) > 0 && args[0] == "checkpoint-ordinary-resume-cleanup" {
		return userCheckpointOrdinaryCleanupCommand(args, out)
	}
	if len(args) > 0 && args[0] == "checkpoint-ordinary-resume-cleanup-repair" {
		return userCheckpointOrdinaryCleanupRepairCommand(args, out)
	}
	if len(args) > 0 && args[0] == "checkpoint-ordinary-resume-disposal-repair" {
		return userCheckpointOrdinaryDisposalRepairCommand(args, out)
	}
	if len(args) > 0 && args[0] == "checkpoint-ordinary-resume-dispose" {
		return userCheckpointOrdinaryDisposalCommand(args, out)
	}
	if len(args) > 0 && args[0] == "checkpoint-ordinary-resume-recover" {
		return userCheckpointOrdinaryRecoveryCommand(args, out)
	}
	if len(args) > 0 && args[0] == "checkpoint-resume-retire" {
		return userCheckpointRetirementCommand(args, out)
	}
	if len(args) > 0 && provisioningCommand(args[0]) {
		return userProvisioningCommand(args, input, out)
	}
	if len(args) > 0 && args[0] == "node-ca-rotation" {
		return userNodeCARotationCommand(args, out)
	}
	if len(args) > 0 && args[0] == "publication-holder" {
		return userPublicationHolderCommand(args, out)
	}
	if len(args) > 0 && (args[0] == "node-revoke" || args[0] == "enrollment-ticket-cancel" || args[0] == "certificate-recovery-cancel") {
		return userNodeAdminCommand(args, out)
	}
	if len(args) > 0 && operatorCommand(args[0]) {
		return userOnboardingCommand(args, input, out)
	}
	if len(args) > 0 && (args[0] == "recovery-root-register" || args[0] == "reboot-retire" || args[0] == "reboot-collect" || args[0] == "reboot-collect-repair" || args[0] == "reboot-collect-status") {
		return userRebootCommand(args, out)
	}
	if len(args) > 0 && args[0] == "certificate-recovery-ticket" {
		return userCertificateRecoveryCommand(args, out)
	}
	if len(args) == 0 {
		return errors.New("usage: shapebox user teardown-approve|node-upgrade-authorize|upgrade-coordinate|recovery-root-register|reboot-retire|reboot-collect|reboot-collect-repair|reboot-collect-status|checkpoint-transition-policy-approve|checkpoint-transition-policy-revoke|checkpoint-transition-prepare|checkpoint-resume-dispose|checkpoint-resume-disposal|checkpoint-resume-retire|admin-users|admin-projects|project-members|user-create|user-disable|project-create|member-set|member-remove|member-set-receipt|member-remove-receipt|nodes|node-maintenance-plan|node-maintenance-set|node-revoke|node-ca-rotation|publication-holder|artifact-policies|enrollment-ticket|enrollment-ticket-cancel|certificate-recovery-ticket|certificate-recovery-cancel|artifact-policy-register|node-capacity-set|project-quota-set|template-register|idle-policy|idle-policy-set|activity|wake|keepalive|keepalive-renew|keepalive-release|checkpoint-cold-recover-contained|checkpoint-cold-recover-uncertain|checkpoint-cold-dispose|checkpoint-cold-recover|checkpoint-cold-status|checkpoint-collect|checkpoint-cancel|checkpoint-abort|checkpoint-suspend-abort|checkpoint-delete|suspend|resume|checkpoint|checkpoint-refresh|login|logout|session|projects|templates|machines|create|start|stop|delete|operation|watch|exec|exec-result|exec-job-start|exec-job-status|exec-job-cancel|exec-job-wait|file-upload|file-download|file-transfer|file-cancel|android-install|android-operation|file-put|file-get|file-result|snapshot-recovery|snapshots|snapshot|snapshot-create|snapshot-delete|snapshot-restore|snapshot-publish|publications|publication|publication-cancel|publication-restore|publication-restore-abort|publication-delete|publication-delete-revoke|publication-retention|publication-collection-reassign [flags]")
	}
	action := args[0]
	if action == "activity" || action == "idle-policy" || action == "idle-policy-set" || action == "wake" || action == "keepalive" || action == "keepalive-renew" || action == "keepalive-release" {
		return userIdleCommand(args, out)
	}
	if action == "file-upload" || action == "file-download" || action == "file-transfer" || action == "file-cancel" {
		return userFileStreamCommand(args, out)
	}
	if isAndroidUserAction(action) {
		return userAndroidCommand(args, out)
	}
	if action == "file-put" || action == "file-get" || action == "file-result" {
		return userFileCommand(args, out)
	}
	if isExecJobAction(action) {
		return userExecJobCommand(args, input, out)
	}
	switch action {
	case "checkpoint-collect", "checkpoint-cancel", "checkpoint-cold-recover-contained", "checkpoint-cold-recover-uncertain", "checkpoint-cold-dispose", "checkpoint-cold-recover", "checkpoint-cold-status", "checkpoint-abort", "checkpoint-suspend-abort", "checkpoint-delete", "suspend", "resume", "checkpoint", "checkpoint-refresh", "login", "logout", "session", "projects", "templates", "machines", "create", "start", "stop", "delete", "operation", "watch", "exec", "exec-result", "snapshot-recovery", "snapshots", "snapshot", "snapshot-create", "snapshot-delete", "snapshot-restore", "snapshot-publish", "publications", "publication", "publication-cancel", "publication-restore", "publication-restore-abort", "publication-delete", "publication-delete-revoke", "publication-retention", "publication-collection-reassign":
	default:
		return errors.New("unknown user command")
	}
	flags := flag.NewFlagSet("user "+action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	origin := flags.String("origin", "", "control plane HTTPS origin")
	home, _ := os.UserHomeDir()
	state := flags.String("state-dir", filepath.Join(home, ".shapebox"), "private user client state directory")
	ca := flags.String("ca-file", "", "custom CA PEM")
	dev := flags.Bool("dev-loopback", false, "allow literal loopback HTTP only")
	jsonOutput := flags.Bool("json", false, "JSON output for snapshot-recovery")
	project := flags.String("project", "", "project ID")
	var restoreBefore string
	if action == "snapshot-recovery" {
		flags.Func("restore-before", "read imports older than this restore operation ID", func(id string) error {
			if restoreBefore != "" || !userclient.ValidRestoreBefore(id) {
				return errors.New("expected one restore operation ID (32 lowercase hex digits)")
			}
			restoreBefore = id
			return nil
		})
	}
	var view, after string
	var limit int
	if action == "machines" {
		flags.StringVar(&view, "view", "all", "machine inventory: active, history or all")
		flags.StringVar(&after, "after", "", "exclusive machine ID cursor")
		flags.IntVar(&limit, "limit", 100, "read one page of 1..1000 machines")
	}
	template := flags.String("template", "", "template ID for create")
	machine := flags.String("machine", "", "machine ID")
	acknowledgeTermination := flags.Bool("acknowledge-termination", false, "authorize termination only within the exact owned contained launch cgroup")
	acknowledgeTargetLoss := flags.Bool("acknowledge-target-data-loss", false, "acknowledge deletion of the uncertain cold target disk changes; retained source checkpoint is preserved")
	acknowledgeLoss := flags.Bool("acknowledge-process-loss", false, "acknowledge that cold recovery loses RAM and running processes")
	checkpoint := flags.String("checkpoint", "", "checkpoint ID")
	discoveryHash := flags.String("discovery-sha256", "", "exact discovery hash for compare-and-swap refresh")
	publication := flags.String("publication", "", "publication ID")
	var tombstoneOperation string
	if action == "publication-delete-revoke" {
		flags.Func("tombstone-operation", "require the exact deletion operation ID (32 lowercase hex digits)", func(id string) error {
			if id == "" || tombstoneOperation != "" {
				return errors.New("expected one nonempty tombstone operation ID")
			}
			tombstoneOperation = id
			return nil
		})
	}
	toNode := flags.String("to-node", "", "node that takes over remote collection (publication-collection-reassign)")
	disposition := flags.String("source-disposition", "", "source_revoked or source_declared_lost (publication-collection-reassign)")
	snapshot := flags.String("snapshot", "", "snapshot ID")
	operation := flags.String("operation", "", "operation ID")
	request := flags.String("request", "", "stable local request name; reuse for exact retries")
	email := flags.String("email", "", "login email")
	commandStdin := flags.Bool("command-stdin", false, "read private exec JSON from redirected standard input")
	execID := flags.String("exec-id", "", "guest execution ID")
	waitExec := flags.Bool("wait", true, "wait for guest execution outcome")
	passwordStdin := flags.Bool("password-stdin", false, "read password from redirected standard input, never arguments")
	timeout := flags.Duration("timeout", 2*time.Minute, "bounded command duration, maximum 30m")
	interval := flags.Duration("interval", 3*time.Second, "operation event reconnect delay 1s..30s")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 {
		return errors.New("invalid user command flags")
	}
	if (action == "watch" || (action == "exec" && *waitExec)) && (*interval < time.Second || *interval > 30*time.Second) {
		return errors.New("interval must be 1s..30s")
	}
	if *acknowledgeTermination && action != "checkpoint-cold-recover-contained" {
		return errors.New("termination acknowledgment only applies to contained recovery")
	}
	if action == "checkpoint-cold-recover-contained" && (!*acknowledgeTermination || !*acknowledgeTargetLoss) {
		return errors.New("contained recovery requires --acknowledge-termination and --acknowledge-target-data-loss")
	}
	if *acknowledgeTargetLoss && action != "checkpoint-cold-recover-uncertain" && action != "checkpoint-cold-recover-contained" {
		return errors.New("target data loss acknowledgment only applies to uncertain cold recovery")
	}
	if action == "checkpoint-cold-recover-uncertain" && !*acknowledgeTargetLoss {
		return errors.New("uncertain cold recovery requires --acknowledge-target-data-loss")
	}
	if *acknowledgeLoss && action != "checkpoint-cold-recover" {
		return errors.New("process loss acknowledgment only applies to cold recovery")
	}
	if action == "checkpoint-cold-recover" && !*acknowledgeLoss {
		return errors.New("cold recovery requires --acknowledge-process-loss; RAM and running processes will be lost")
	}
	if *timeout < time.Second || *timeout > 30*time.Minute {
		return errors.New("timeout must be 1s..30m")
	}
	if (*toNode != "" || *disposition != "") != (action == "publication-collection-reassign") {
		return errors.New("publication-collection-reassign requires --to-node and --source-disposition, which apply to no other command")
	}
	if action == "publication-collection-reassign" && (*toNode == "" || (*disposition != "source_revoked" && *disposition != "source_declared_lost")) {
		return errors.New("--source-disposition must be source_revoked or source_declared_lost")
	}
	if *jsonOutput && action != "snapshot-recovery" {
		return errors.New("--json only applies to snapshot-recovery; other commands already return JSON")
	}
	if *commandStdin && action != "exec" {
		return errors.New("command input only applies to exec")
	}
	if action == "exec" && !*commandStdin {
		return errors.New("exec requires --command-stdin; redirect private JSON input")
	}
	if action != "login" && (*email != "" || *passwordStdin) {
		return errors.New("login flags only apply to login")
	}
	if action == "login" && (!*passwordStdin || *email == "") {
		return errors.New("login requires --email and --password-stdin; redirect password input")
	}
	c, e := userclient.Open(userclient.Config{Origin: *origin, StateDirectory: *state, CAFile: *ca, DevLoopback: *dev})
	if e != nil {
		return e
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	print := func(data json.RawMessage) error { return printUserResult(out, data) }
	switch action {
	case "exec":
		if file, ok := input.(*os.File); ok {
			info, err := file.Stat()
			if err != nil || info.Mode()&os.ModeCharDevice != 0 {
				return errors.New("redirect private exec JSON; terminal echo is not allowed")
			}
		}
		raw, err := readBoundedInput(ctx, input, 32769)
		if err != nil || len(raw) > 32768 || !utf8.Valid(raw) {
			return errors.New("invalid or oversized exec input")
		}
		in := userclient.ExecInput{Cwd: "/", TimeoutMS: 30000, MaxOutputBytes: 16384}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&in) != nil || decoder.Decode(&struct{}{}) != io.EOF {
			return errors.New("invalid exec JSON")
		}
		data, err := c.Exec(ctx, *request, *project, *machine, in)
		if err != nil {
			return err
		}
		if !*waitExec {
			return print(data)
		}
		var admitted struct {
			Exec struct {
				ID string `json:"id"`
			} `json:"exec"`
		}
		if json.Unmarshal(data, &admitted) != nil || admitted.Exec.ID == "" {
			return errors.New("invalid exec admission")
		}
		data, err = c.WaitExec(ctx, *project, *machine, admitted.Exec.ID, *interval)
		if err != nil {
			return err
		}
		return print(data)
	case "exec-result":
		data, err := c.ExecResult(ctx, *project, *machine, *execID)
		if err != nil {
			return err
		}
		return print(data)
	case "login":
		if file, ok := input.(*os.File); ok {
			info, e := file.Stat()
			if e != nil {
				return errors.New("cannot inspect password input")
			}
			if info.Mode()&os.ModeCharDevice != 0 {
				return errors.New("redirect password input; terminal password echo is not allowed")
			}
		}
		data, e := readPassword(ctx, input)
		if e != nil {
			return errors.New("password input failed or timed out")
		}
		if len(data) > 1026 {
			return errors.New("password input exceeds bound")
		}
		password := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
		if strings.ContainsAny(password, "\r\n") {
			return errors.New("password input must contain one line")
		}
		if e = c.Login(ctx, *email, password); e != nil {
			return e
		}
		_, e = fmt.Fprintln(out, "Signed in. Session saved in private local state.")
		return e
	case "session":
		data, e := c.Session(ctx)
		if e != nil {
			return e
		}
		return print(data)
	case "logout":
		if e = c.Logout(ctx); e != nil {
			return e
		}
		_, e = fmt.Fprintln(out, "Signed out. Local session cleared.")
		return e
	case "machines":
		singlePage := false
		flags.Visit(func(f *flag.Flag) {
			if f.Name == "limit" || f.Name == "after" {
				singlePage = true
			}
		})
		data, err := c.MachineInventory(ctx, *project, view, after, limit, singlePage)
		if err != nil {
			return err
		}
		return print(data)
	case "checkpoint-cold-status", "checkpoint", "projects", "templates", "operation", "snapshot-recovery", "snapshots", "snapshot", "publications", "publication", "publication-retention":
		id := *operation
		if action == "snapshot-recovery" {
			id = restoreBefore
		}
		if action == "checkpoint-cold-status" {
			id = *machine
		}
		if action == "checkpoint" {
			id = *checkpoint
		}
		if action == "publication" || action == "publication-retention" {
			id = *publication
		}
		if action == "snapshot" {
			id = *snapshot
		}
		data, e := c.Get(ctx, *project, action, id)
		if e != nil {
			return e
		}
		if action == "snapshot-recovery" && !*jsonOutput {
			return printSnapshotRecovery(out, data)
		}
		return print(data)
	case "checkpoint-cold-recover-contained":
		data, e := c.RecoverContainedColdCheckpoint(ctx, *request, *project, *machine, *acknowledgeTermination, *acknowledgeTargetLoss)
		if e != nil {
			return e
		}
		return print(data)
	case "checkpoint-cold-recover-uncertain":
		data, e := c.RecoverUncertainColdCheckpoint(ctx, *request, *project, *machine, *acknowledgeTargetLoss)
		if e != nil {
			return e
		}
		return print(data)
	case "checkpoint-cold-recover":
		data, e := c.ColdRecoverCheckpoint(ctx, *request, *project, *machine, *acknowledgeLoss)
		if e != nil {
			return e
		}
		return print(data)
	case "checkpoint-collect", "checkpoint-cancel":
		data, e := c.Mutate(ctx, *request, *project, action, *checkpoint)
		if e != nil {
			return e
		}
		return print(data)
	case "checkpoint-refresh":
		data, e := c.RefreshCheckpointDiscovery(ctx, *project, *checkpoint, *discoveryHash)
		if e != nil {
			return e
		}
		return print(data)
	case "publication-delete-revoke":
		var data json.RawMessage
		if tombstoneOperation == "" {
			data, e = c.Mutate(ctx, *request, *project, action, *publication)
		} else {
			data, e = c.RevokePublicationDeletion(ctx, *request, *project, *publication, tombstoneOperation)
		}
		if e != nil {
			return e
		}
		return print(data)
	case "publication-collection-reassign":
		data, e := c.ReassignPublicationCollection(ctx, *request, *project, *publication, *toNode, *disposition)
		if e != nil {
			return e
		}
		return print(data)
	case "watch":
		return c.Watch(ctx, *project, *operation, *interval, print)
	default:
		target := *machine
		if action == "create" {
			target = *template
		} else if action == "snapshot-delete" || action == "snapshot-restore" || action == "snapshot-publish" {
			target = *snapshot
		}
		if action == "publication-cancel" || action == "publication-restore" || action == "publication-delete" {
			target = *publication
		}
		data, e := c.Mutate(ctx, *request, *project, action, target)
		if e != nil {
			var refusal *userclient.APIError
			if forkRestoreAction(action) && errors.As(e, &refusal) && refusal.Status == 409 &&
				refusal.Code == "no_capacity" && refusal.Reason == "snapshot_initramfs_required" {
				return fmt.Errorf("%w. Capture a new snapshot from a profile with a pinned immutable initramfs. Publishing the old snapshot cannot add the missing pin.", e)
			}
			return e
		}
		if e = print(data); e != nil {
			return e
		}
		printForkDisclosure(action, data)
		return nil
	}
}

func readPassword(ctx context.Context, input io.Reader) ([]byte, error) {
	return readBoundedInput(ctx, input, 1027)
}

func readBoundedInput(ctx context.Context, input io.Reader, limit int64) ([]byte, error) {
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() { data, e := io.ReadAll(io.LimitReader(input, limit)); done <- result{data, e} }()
	select {
	case r := <-done:
		return r.data, r.err
	case <-ctx.Done():
		if closer, ok := input.(io.Closer); ok {
			closer.Close()
		}
		return nil, ctx.Err()
	}
}

func printUserResult(out io.Writer, data json.RawMessage) error {
	var formatted any
	// Keep 64-bit identifiers exact when formatting API replies for reuse.
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if decoder.Decode(&formatted) != nil || decoder.Decode(new(any)) != io.EOF {
		return errors.New("invalid API result")
	}
	// Watch treats a successful emission as a complete snapshot, including
	// the final operation result. Check the byte count as well as the error.
	raw, err := json.MarshalIndent(formatted, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	n, err := out.Write(raw)
	if err == nil && n != len(raw) {
		return io.ErrShortWrite
	}
	return err
}
