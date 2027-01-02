// shapebox provides local operator tools and a separate authenticated user API client.
package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"github.com/shapehost/shapebox/internal/userclient"
	"io"
	"os"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/bootstrapfile"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/securityepoch"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/migrations"
)

func run(args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == serviceinstall.UpgradeSupervisorChildCommand {
		return upgradeSupervisorChild(args[1:], out)
	}
	if len(args) >= 2 && args[0] == "node" && args[1] == "upgrade-verify" {
		return nodeUpgradeVerify(args[2:], out)
	}
	if len(args) >= 2 && args[0] == "node" && args[1] == "upgrade-apply" {
		return nodeUpgradeRecover(args[2:], out)
	}
	if len(args) >= 2 && args[0] == "node" && args[1] == "upgrade-supervisor-check" {
		return upgradeSupervisorCheck(args[2:], out)
	}
	if len(args) > 0 && serviceinstall.UpgradeProbeCommand(args[0]).Valid() {
		return runUpgradeProbeChild(args[1:], out, serviceinstall.UpgradeProbeCommand(args[0]))
	}
	if len(args) > 0 && args[0] == "preview-operator" {
		return previewOperatorCommand(args[1:], os.Stdin)
	}
	if len(args) > 0 && args[0] == "diagnostics" {
		return diagnosticsCommand(args[1:], out)
	}
	if len(args) > 0 && args[0] == "audit" {
		return auditCommand(args[1:], out)
	}
	if len(args) > 0 && args[0] == "db" {
		return dbCommand(args[1:], out)
	}
	if len(args) > 0 && args[0] == "release" {
		return releaseCommand(args[1:], out)
	}
	if len(args) >= 2 && args[0] == "auth" && args[1] == "oidc" {
		return localOIDCCommand(args[2:], out, executeLocalOIDC)
	}
	if len(args) > 0 && args[0] == "auth" {
		return localAuthCommandInput(args[1:], os.Stdin, out, executeLocalRecovery)
	}
	if len(args) >= 2 && args[0] == "node" && args[1] == "runtime-recover" {
		return runtimeRecovery(args[2:], out)
	}
	if len(args) >= 2 && args[0] == "node" && args[1] == "runtime-recover-evidence" {
		return runtimeRecoveryEvidence(args[2:], out)
	}
	if len(args) >= 2 && args[0] == "node" && args[1] == "file-stream-repair" {
		return fileStreamRepair(args[2:], out)
	}
	if len(args) >= 2 && args[0] == "checkpoint" && args[1] == "command-hash" {
		return checkpointCommandHashCommand(args[2:], out)
	}
	if len(args) > 0 && args[0] == "user" {
		return userCommand(args[1:], out)
	}
	if len(args) >= 2 && args[0] == "node" && (args[1] == "service-plan" || args[1] == "service-apply" || args[1] == "network-recover") {
		return nodeServices(args[1], args[2:], out)
	}
	if len(args) >= 2 && args[0] == "node" && args[1] == "teardown-plan" {
		return nodeTeardownPlan(args[2:], out)
	}
	if len(args) >= 2 && args[0] == "node" && args[1] == "teardown-apply" {
		return nodeTeardownApply(args[2:], out)
	}
	if len(args) >= 2 && args[0] == "node" && args[1] == "teardown-verify" {
		return nodeTeardownVerify(args[2:], out)
	}
	if len(args) >= 2 && args[0] == "node" && args[1] == "host-stack-sanction" {
		return nodeHostStackSanction(args[2:], out)
	}
	if len(args) >= 2 && args[0] == "node" && args[1] == "trust-stage" {
		return nodeTrustStage(args[2:], out)
	}
	if len(args) >= 2 && args[0] == "node" && args[1] == "install" {
		return nodeInstall(args[2:], out)
	}
	if len(args) > 0 && args[0] == "node-ca-init" {
		return nodeCA(args[1:], out)
	}
	if len(args) > 0 && args[0] == "execution-key-init" {
		return executionKeyInit(args[1:], out)
	}
	if len(args) > 0 && args[0] == "execution-key-public" {
		return executionKeyPublic(args[1:], out)
	}
	if len(args) == 0 || args[0] != "bootstrap" {
		return fmt.Errorf("usage: shapebox bootstrap --config FILE --token-file FILE [--ttl 15m]")
	}
	flags := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	settings := flags.String("config", "", "strict configuration file")
	tokenFile := flags.String("token-file", "", "new or existing private token file")
	renew := flags.Bool("renew-expired", false, "explicitly renew the same expired unused bootstrap token")
	ttl := flags.Duration("ttl", 15*time.Minute, "bootstrap lifetime")
	if err := flags.Parse(args[1:]); err != nil {
		return fmt.Errorf("invalid bootstrap flags")
	}
	if flags.NArg() != 0 || *settings == "" || *tokenFile == "" || *ttl < time.Minute || *ttl > time.Hour {
		return fmt.Errorf("config/token-file and TTL1m..1h required")
	}
	c, err := config.Load(*settings)
	if err != nil {
		return fmt.Errorf("invalid control-plane configuration: %w", err)
	}
	secret, err := config.ReadSecret(c.DatabaseURLFile)
	if err != nil {
		return fmt.Errorf("database credential file rejected: %w", err)
	}
	db, err := sql.Open("pgx", strings.TrimSpace(string(secret)))
	if err != nil {
		return fmt.Errorf("database configuration rejected")
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err = db.PingContext(ctx); err != nil {
		return fmt.Errorf("database unavailable")
	}
	if c.RoleSplit() {
		// SEC-07 role split: database_url_file is the runtime role, which
		// cannot migrate. `shapebox db migrate` must have run first.
		if err = migrations.Verify(ctx, db); err != nil {
			return fmt.Errorf("database schema is not current for this release or not readable by database_runtime_role; run `shapebox db migrate --config FILE` as the migration account first")
		}
		// Check the effective login and grants before preparing a token file
		// for either issuance or renewal. Driver errors may contain the DSN.
		if err = migrations.CheckRuntimeRole(ctx, db, c.DatabaseRuntimeRole); err != nil {
			var role *migrations.RuntimeRoleError
			if errors.As(err, &role) {
				return role
			}
			return errors.New("database runtime role check failed")
		}
	} else {
		// REL-05 A3: bootstrap applies migrations too, so it makes the same floor check
		// as a control-plane start (report only).
		floor, err := migrations.ApplyAndObserveSecurityFloor(ctx, db, securityepoch.Current)
		if errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("database migration timed out; see docs/operator/upgrade.md for indexes to build beforehand")
		} else if err != nil {
			return fmt.Errorf("database migration failed")
		}
		if m := floor.Message(); m != "" {
			fmt.Fprintln(os.Stderr, m)
		}
	}
	// File durability precedes database issue. Preserve the file on every error;
	// a retry must use its identical token rather than silently rotate identity.
	if *renew {
		if _, err := config.ReadSecret(*tokenFile); err != nil {
			return fmt.Errorf("renewal requires the existing protected bootstrap token file")
		}
	}
	token, err := bootstrapfile.Prepare(*tokenFile)
	if err != nil {
		return fmt.Errorf("bootstrap token file rejected: %w", err)
	}
	service := auth.NewService(db)
	if *renew {
		err = service.RenewBootstrap(ctx, token, *ttl)
	} else {
		err = service.IssueBootstrap(ctx, token, *ttl)
	}
	if err != nil {
		return fmt.Errorf("bootstrap issuance failed; token file retained for reconciliation")
	}
	_, err = fmt.Fprintln(out, "Bootstrap issued; retrieve the token from the protected token file.")
	return err
}
func commandFailure(err error, out io.Writer) int {
	var pending *userclient.AdmissionPendingError
	if errors.As(err, &pending) {
		fmt.Fprintln(out, `{"error":"exec_retirement_pending","admission_status":"not_admitted","retryable":true}`)
		return 75
	}
	if errors.Is(err, errAuditVerifyFailed) {
		fmt.Fprintln(out, err)
		return 4
	}
	fmt.Fprintln(out, err)
	return 1
}
func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		os.Exit(commandFailure(err, os.Stderr))
	}
}
