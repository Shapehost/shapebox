// control-plane-recovery is the operator backup/restore tool for a whole
// control-plane installation. It never prints credentials, key material,
// database URLs or row data; output is a sanitized JSON summary.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/publicationconfig"
	"github.com/shapehost/shapebox/internal/snapshotpublication"
)

const usage = `usage: control-plane-recovery <command> [flags]

commands:
  generate-wrapping-key --output FILE
  export-keys   --config SERVER.json --wrapping-key FILE --output FILE
                [--identity-output custody-identity.json]
  backup        --config SERVER.json --output NEW-DIR --postgres-bin DIR [--timeout 30m]
  upgrade-check --config SERVER.json [--timeout 30s]   (read-only; run from the new release)
  verify-backup --backup DIR [--publication-backend FILE ...] [--artifact-concurrency 4]
  verify-restore --backup DIR --scratch-database-url FILE --postgres-bin DIR [--timeout 30m]
  decrypt-backup --sealed FILE --encryption-key FILE --output NEW-DIR
  scheduled-backup --schedule FILE
  prepare-source-key-compromise --config SERVER.json --output NEW-RECEIPT.json
  verify-key-bundle --backup DIR --keys FILE --wrapping-key FILE
  restore       --backup DIR --target-config SERVER.json --postgres-bin DIR
                --mode fenced --source-execution-key retained|compromised
                [--publication-backend FILE ...] [--artifact-concurrency 4] [--timeout 2h]
  restore       --backup DIR --keys FILE --wrapping-key FILE --target-config SERVER.json
                --postgres-bin DIR --mode takeover --attestation FILE
                [--publication-backend FILE ...] [--artifact-concurrency 4] [--timeout 2h]

verify-backup, decrypt-backup, verify-restore, verify-key-bundle and both restore modes accept
[--backup-manifest-sha256 HEX] to require the independently recorded SHA-256
of the exact manifest.json bytes (64 lowercase hexadecimal characters).

--artifact-concurrency N (1-16) verifies N publications at once, each reading
two chunks ahead (3N object GETs in flight per backend); 1 is strictly serial.
`

type repeated []string

func (r *repeated) String() string     { return strings.Join(*r, ",") }
func (r *repeated) Set(v string) error { *r = append(*r, v); return nil }

func main() {
	syscall.Umask(0o077)
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	result, err := run(ctx, os.Args[1], os.Args[2:])
	if err != nil {
		// Errors are constructed from fixed, non-secret reasons only.
		fmt.Fprintln(os.Stderr, "control-plane-recovery:", err)
		if result != nil {
			_ = emit(os.Stdout, result)
		}
		os.Exit(1)
	}
	emitSuccess(os.Args[1], result)
}

func emitSuccess(command string, result any) {
	switch command {
	case "restore":
		emitCommittedRestore(result)
	case "prepare-source-key-compromise":
		emitAfterWrite(result, "candidate receipt written but summary output failed. Keep the installation offline and review the new file before changing configuration.")
	default:
		_ = emit(os.Stdout, result)
	}
}

func emitCommittedRestore(result any) {
	emitAfterWrite(result, "restore committed but receipt output failed. Keep the target offline and follow the interrupted restore procedure.")
}

func emitAfterWrite(result any, failure string) {
	// On stdout Go normally exits on SIGPIPE before Write returns EPIPE.
	// Only change signal handling once the operation has committed.
	signal.Ignore(syscall.SIGPIPE)
	if err := emit(os.Stdout, result); err != nil {
		// The operation may already have committed. A failed output is
		// never a reason to run a restore or another mutation again.
		fmt.Fprintln(os.Stderr, "control-plane-recovery:", failure)
		os.Exit(1)
	}
}

// Restore output must match the exact bytes published by createPrivateJSON.
// Keep encoding and writer errors out of the public diagnostic.
func emit(out io.Writer, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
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

func run(ctx context.Context, command string, args []string) (any, error) {
	if command == "prepare-source-key-compromise" {
		return prepareSourceKeyCompromise(args)
	}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	var configPath, output, identityOutput, wrapping, postgres, backup, keys, target, mode, attestation, sourceExecutionKey, scratch, sealed, encryptionKey, schedule string
	var backends, manifestPins repeated
	var timeout time.Duration
	var artifactConcurrency int
	fs.StringVar(&configPath, "config", "", "installed control-plane JSON configuration")
	fs.StringVar(&output, "output", "", "new protected output path")
	fs.StringVar(&identityOutput, "identity-output", "", "export-keys only: also write the bundle's public custody identity (new file, 0644) for the scheduled backup's custody_identity_file")
	fs.StringVar(&wrapping, "wrapping-key", "", "protected key-bundle wrapping key file")
	fs.StringVar(&postgres, "postgres-bin", "", "real directory containing pg_dump and pg_restore")
	fs.StringVar(&backup, "backup", "", "protected backup directory")
	fs.Var(&manifestPins, "backup-manifest-sha256", "expected SHA-256 of manifest.json (64 lowercase hexadecimal characters)")
	fs.StringVar(&keys, "keys", "", "protected wrapped key bundle")
	fs.StringVar(&target, "target-config", "", "target installation control-plane JSON configuration")
	fs.StringVar(&mode, "mode", "", "fenced or takeover")
	fs.StringVar(&attestation, "attestation", "", "protected takeover attestation")
	fs.StringVar(&sourceExecutionKey, "source-execution-key", "", "fenced only, required (no default): retained keeps the source execution public key as a verification-only retired key; compromised never lists it")
	fs.StringVar(&scratch, "scratch-database-url", "", "protected URL file of a scratch server maintenance database (role may create databases)")
	fs.StringVar(&sealed, "sealed", "", "sealed backup file (backup.sealed)")
	fs.StringVar(&encryptionKey, "encryption-key", "", "protected backup encryption key file")
	fs.StringVar(&schedule, "schedule", "", "scheduled-backup JSON configuration")
	fs.Var(&backends, "publication-backend", "protected publication backend configuration (repeatable)")
	fs.DurationVar(&timeout, "timeout", 0, "overall deadline")
	fs.IntVar(&artifactConcurrency, "artifact-concurrency", cprecovery.DefaultArtifactVerifyConcurrency, "verify-backup and restore: publications verified at once (1-16; 1 is strictly serial)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return nil, errors.New("invalid arguments")
	}
	var manifestPin string
	if len(manifestPins) > 0 {
		switch command {
		case "verify-backup", "decrypt-backup", "verify-restore", "verify-key-bundle", "restore":
		default:
			return nil, errors.New("--backup-manifest-sha256 is only for verify-backup, decrypt-backup, verify-restore, verify-key-bundle and restore")
		}
		if len(manifestPins) != 1 || len(manifestPins[0]) != 64 || strings.Trim(manifestPins[0], "0123456789abcdef") != "" {
			return nil, errors.New("--backup-manifest-sha256 requires one digest of 64 lowercase hexadecimal characters")
		}
		manifestPin = manifestPins[0]
	}
	if identityOutput != "" && command != "export-keys" {
		return nil, errors.New("--identity-output is only for export-keys")
	}
	verifyOptions, err := cprecovery.ArtifactVerifyConcurrency(artifactConcurrency)
	if err != nil {
		return nil, errors.New("--artifact-concurrency must be 1-16")
	}
	loadConfig := func() (config.Config, error) {
		cfg, err := config.Load(configPath)
		if err != nil {
			return cfg, errors.New("invalid control-plane configuration")
		}
		return cfg, nil
	}
	switch command {
	case "generate-wrapping-key":
		if output == "" {
			return nil, errors.New("--output required")
		}
		if err := cprecovery.GenerateWrappingKey(output); err != nil {
			return nil, err
		}
		return map[string]string{"wrapping_key": "created"}, nil
	case "export-keys":
		cfg, err := loadConfig()
		if err != nil {
			return nil, err
		}
		id, err := cprecovery.ExportKeysWithIdentity(cfg, wrapping, output, identityOutput)
		if err != nil {
			return nil, err
		}
		if identityOutput != "" {
			return map[string]any{"exported": id, "custody_identity": "created"}, nil
		}
		return map[string]any{"exported": id}, nil
	case "backup":
		cfg, err := loadConfig()
		if err != nil {
			return nil, err
		}
		m, err := cprecovery.Backup(ctx, cprecovery.BackupOptions{Config: cfg, Output: output, PostgresBin: postgres, Timeout: timeout})
		if err != nil {
			return nil, err
		}
		return m, nil
	case "upgrade-check":
		cfg, err := loadConfig()
		if err != nil {
			return nil, err
		}
		r, err := cprecovery.UpgradeCheck(ctx, cfg, timeout)
		if err != nil {
			return nil, err
		}
		return r, nil
	case "verify-backup":
		v, err := cprecovery.VerifyBackupPinned(backup, manifestPin)
		if err != nil {
			return nil, err
		}
		stores, closeAll, err := loadBackends(backends, verifyOptions.StoreConnections())
		if err != nil {
			return nil, err
		}
		defer closeAll()
		result, err := cprecovery.VerifyArtifactsWith(ctx, v.Artifacts, stores, verifyOptions)
		if err != nil {
			return nil, err
		}
		summary := map[string]any{"backup_manifest_sha256": v.ManifestSHA256, "snapshot_at": v.Manifest.SnapshotAt, "artifacts": result}
		if len(result.Failures) != 0 || result.Verified != result.References {
			return summary, errors.New("referenced artifacts are missing or do not match their pinned digests")
		}
		return summary, nil
	case "verify-key-bundle":
		if backup == "" || keys == "" || wrapping == "" {
			return nil, errors.New("--backup, --keys and --wrapping-key required")
		}
		// Keep both backup paths directly traceable to the operator flag.
		var id cprecovery.KeyIdentity
		var digest string
		if manifestPin == "" {
			id, err = cprecovery.VerifyKeyBundle(backup, keys, wrapping)
		} else {
			id, digest, err = cprecovery.VerifyKeyBundlePinned(backup, keys, wrapping, manifestPin)
		}
		if err != nil {
			return nil, err
		}
		summary := map[string]any{"key_bundle": "verified", "keys": id}
		// Only pinned checks can serve as custody evidence for a specific recovery point.
		if manifestPin != "" {
			summary["backup_manifest_sha256"] = digest
		}
		return summary, nil
	case "verify-restore":
		r, err := cprecovery.VerifyRestore(ctx, cprecovery.RestoreCheckOptions{Backup: backup, BackupManifestSHA256: manifestPin, DatabaseURLFile: scratch, PostgresBin: postgres, Timeout: timeout})
		return r, err
	case "decrypt-backup":
		if sealed == "" || encryptionKey == "" || output == "" {
			return nil, errors.New("--sealed, --encryption-key and --output required")
		}
		sum, err := cprecovery.OpenSealed(sealed, encryptionKey, manifestPin, output)
		if err != nil {
			return nil, err
		}
		return map[string]string{"backup_manifest_sha256": sum, "output": "created"}, nil
	case "scheduled-backup":
		sc, err := cprecovery.LoadSchedule(schedule)
		if err != nil {
			return nil, err
		}
		st, err := cprecovery.ScheduleRun{Config: sc, Log: os.Stderr}.Run(ctx)
		return st, err
	case "restore":
		opts := cprecovery.RestoreOptions{Backup: backup, BackupManifestSHA256: manifestPin, KeyBundle: keys, WrappingKey: wrapping, TargetConfigPath: target, PostgresBin: postgres, Mode: mode, AttestationPath: attestation, SourceExecutionKey: sourceExecutionKey, ArtifactVerify: verifyOptions, Timeout: timeout}
		// Key inputs first (a fenced restore needs --source-execution-key),
		// before any backend configuration is opened.
		if err := opts.CheckKeyInputs(); err != nil {
			return nil, err
		}
		stores, closeAll, err := loadBackends(backends, verifyOptions.StoreConnections())
		if err != nil {
			return nil, err
		}
		defer closeAll()
		opts.Backends = stores
		r, err := cprecovery.Restore(ctx, opts)
		if err != nil {
			return r, err
		}
		if r.CleanupSyncUnconfirmed {
			fmt.Fprintln(os.Stderr, "warning: restore committed but receipt cleanup sync failed. Startup may refuse after reboot. Keep the staging link intact if it reappears.")
		}
		return r, nil
	}
	return nil, errors.New("unknown command")
}

// Only accept the two paths needed for offline preparation. A repeated
// path must never silently select another installation or output file.
func prepareSourceKeyCompromise(args []string) (any, error) {
	fs := flag.NewFlagSet("prepare-source-key-compromise", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var configs, outputs repeated
	fs.Var(&configs, "config", "installed control-plane JSON configuration")
	fs.Var(&outputs, "output", "new protected receipt")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || len(configs) != 1 || len(outputs) != 1 || configs[0] == "" || outputs[0] == "" {
		return nil, errors.New("prepare-source-key-compromise requires exactly one --config and one --output")
	}
	cfg, err := config.Load(configs[0])
	if err != nil {
		return nil, errors.New("invalid control-plane configuration")
	}
	change, err := cprecovery.PrepareSourceKeyCompromise(cfg, outputs[0])
	if err != nil {
		return nil, err
	}
	return change, nil
}

// loadBackends opens each protected publication destination and keys it by
// the exact identity recorded on publications made through it.
// connections sizes each store's pool to the GETs verification keeps in flight.
func loadBackends(paths []string, connections int) (map[cprecovery.BackendKey]snapshotpublication.Backend, func(), error) {
	out := map[cprecovery.BackendKey]snapshotpublication.Backend{}
	var closers []func()
	closeAll := func() {
		for _, c := range closers {
			c()
		}
	}
	for _, p := range paths {
		identity, store, err := publicationconfig.LoadWith(p, publicationconfig.LoadOptions{MaxConnections: connections})
		if err != nil {
			closeAll()
			return nil, nil, errors.New("publication backend configuration unavailable")
		}
		closers = append(closers, store.Close)
		out[cprecovery.BackendKey{ID: identity.ID, ConfigSHA256: identity.ConfigSHA256}] = store
	}
	return out, closeAll, nil
}
