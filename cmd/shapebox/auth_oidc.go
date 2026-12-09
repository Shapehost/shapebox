package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/migrations"
)

type localOIDCFunc func(context.Context, config.Config, string, string, string, string) error

// Mapping requires trusted local database authority. Provider email claims are
// never used to link accounts, and this command never creates users or roles.
func localOIDCCommand(args []string, out io.Writer, execute localOIDCFunc) error {
	if len(args) == 0 || (args[0] != "bind" && args[0] != "unbind") {
		return errors.New("usage: shapebox auth oidc bind|unbind --config FILE --issuer URL --subject SUBJECT [--email EXISTING_ACCOUNT]")
	}
	action := args[0]
	f := flag.NewFlagSet("auth oidc", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	path := f.String("config", "", "protected control-plane configuration")
	issuer := f.String("issuer", "", "exact provider issuer")
	subject := f.String("subject", "", "exact provider subject")
	email := f.String("email", "", "existing enabled account; required for bind")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 || *path == "" || *issuer == "" || *subject == "" || (action == "bind" && *email == "") || (action == "unbind" && *email != "") {
		return errors.New("invalid OIDC mapping arguments")
	}
	c, err := recoveryConfig(*path)
	if err != nil {
		return errors.New("OIDC mapping requires valid owner-only control-plane configuration")
	}
	// Removal remains possible after provider configuration is removed or changed.
	if action == "bind" && (c.OIDC == nil || c.OIDC.Issuer != *issuer) {
		return errors.New("binding requires the configured OIDC issuer")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err = execute(ctx, c, action, *issuer, *subject, *email); err != nil {
		return errors.New("OIDC mapping failed or outcome unknown; exact retries are safe")
	}
	if err = json.NewEncoder(out).Encode(map[string]string{"oidc_mapping": action}); err != nil {
		return errors.New("OIDC mapping committed but receipt unavailable")
	}
	return nil
}

func executeLocalOIDC(ctx context.Context, c config.Config, action, issuer, subject, email string) error {
	secret, err := config.ReadSecret(c.DatabaseURLFile)
	if err != nil {
		return err
	}
	defer clear(secret)
	db, err := sql.Open("pgx", strings.TrimSpace(string(secret)))
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(2)
	if err = db.PingContext(ctx); err != nil {
		return err
	}
	if err = migrations.Verify(ctx, db); err != nil {
		return err
	}
	// An unbind records its audit event (SEC-07) under the control plane's
	// head lock timeout, so a held chain head fails the command with nothing
	// committed, as it fails the API; an exact retry is safe.
	schema, err := audit.SessionSchema(ctx, db)
	if err != nil {
		return err
	}
	audit.Configure(audit.Recorder{LockTimeout: time.Duration(c.AuditHeadLockTimeoutMS) * time.Millisecond, Schema: schema})
	s := auth.NewService(db)
	if action == "bind" {
		return s.BindOIDC(ctx, issuer, subject, email)
	}
	if action == "unbind" {
		return s.UnbindOIDC(ctx, issuer, subject)
	}
	return errors.New("invalid mapping action")
}
