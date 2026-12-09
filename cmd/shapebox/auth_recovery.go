package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/migrations"
)

type localRecoveryFunc func(context.Context, config.Config, string, string) (auth.PasswordChangeResult, error)

// Local recovery has database-operator authority, not HTTP administrator authority.
// It never provisions a database, migrates it, or creates an account.
func localAuthCommandInput(args []string, input io.Reader, out io.Writer, recover localRecoveryFunc) error {
	if len(args) == 0 || args[0] != "recover" {
		return errors.New("usage: shapebox auth recover --config FILE --email EMAIL --password-stdin")
	}
	flags := flag.NewFlagSet("auth recover", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "protected control-plane configuration")
	email := flags.String("email", "", "existing enabled local administrator")
	stdin := flags.Bool("password-stdin", false, "read new password from redirected standard input")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *path == "" || *email == "" || !*stdin {
		return errors.New("recovery requires config, email and password-stdin; password arguments are not accepted")
	}
	c, err := recoveryConfig(*path)
	if err != nil {
		return errors.New("recovery requires a valid owner-only control-plane configuration")
	}
	if file, ok := input.(*os.File); ok {
		info, err := file.Stat()
		if err != nil || info.Mode()&os.ModeCharDevice != 0 {
			return errors.New("redirect password input; terminal password echo is not allowed")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	data, err := readPassword(ctx, input)
	if err != nil {
		return errors.New("password input failed or timed out")
	}
	defer clear(data)
	if len(data) > 1026 {
		return errors.New("password input exceeds bound")
	}
	password := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	if strings.ContainsAny(password, "\r\n") {
		return errors.New("password input must contain one line")
	}
	result, err := recover(ctx, c, *email, password)
	if err != nil {
		// Neither database-driver errors nor user input may reach the terminal.
		return errors.New("recovery failed or its outcome is unknown; try signing in with the new password before an explicit retry")
	}
	if err = json.NewEncoder(out).Encode(struct {
		Change         auth.PasswordChangeResult `json:"password_change"`
		SignInRequired bool                      `json:"sign_in_required"`
	}{result, true}); err != nil {
		return errors.New("recovery committed but its receipt could not be written; sign in with the new password")
	}
	return nil
}

func recoveryConfig(path string) (config.Config, error) {
	var c config.Config
	data, err := config.ReadSecret(path)
	if err != nil {
		return c, err
	}
	defer clear(data)
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err = d.Decode(&c); err != nil {
		return c, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return c, errors.New("trailing configuration")
	}
	return c, c.Validate()
}

func executeLocalRecovery(ctx context.Context, c config.Config, email, password string) (auth.PasswordChangeResult, error) {
	var empty auth.PasswordChangeResult
	secret, err := config.ReadSecret(c.DatabaseURLFile)
	if err != nil {
		return empty, err
	}
	defer clear(secret)
	db, err := sql.Open("pgx", strings.TrimSpace(string(secret)))
	if err != nil {
		return empty, err
	}
	defer db.Close()
	db.SetMaxOpenConns(2)
	if err = db.PingContext(ctx); err != nil {
		return empty, err
	}
	if err = migrations.Verify(ctx, db); err != nil {
		return empty, err
	}
	return auth.NewService(db).RecoverLocalAdministrator(ctx, email, password)
}
