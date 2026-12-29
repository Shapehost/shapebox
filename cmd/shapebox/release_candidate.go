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
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/release"
)

const upgradeCandidateUsage = "shapebox release verify-upgrade-candidate --manifest FILE --signature FILE --archive FILE --trusted-key FILE --version VERSION --os linux --arch amd64 --expected-source-commit COMMIT --expected-archive-sha256 SHA256 --expected-manifest-sha256 SHA256 --min-security-epoch N --cp-release VERSION --cp-schema-version N [--previous-release VERSION]"

// This receipt is an offline comparison with operator-supplied pins. The
// issuer independently authenticates its own catalog, key roles and live
// state. It never accepts a receipt in place of the archive.
type upgradeCandidateReceipt struct {
	Operation          string `json:"operation"`
	Version            string `json:"version"`
	SourceCommit       string `json:"source_commit"`
	KeyID              string `json:"key_id"`
	ManifestSHA256     string `json:"manifest_sha256"`
	SignatureSHA256    string `json:"signature_sha256"`
	ArchiveSHA256      string `json:"archive_sha256"`
	CompatSHA256       string `json:"compat_sha256"`
	SecurityEpoch      int    `json:"security_epoch"`
	MinSecurityEpoch   int    `json:"min_security_epoch"`
	CPRelease          string `json:"cp_release"`
	PreviousRelease    string `json:"previous_release,omitempty"`
	CPSchemaVersion    int    `json:"cp_schema_version"`
	CPMinSchemaVersion int    `json:"cp_min_schema_version"`
	NodeAgentSHA256    string `json:"node_agent_sha256"`
	NodeAgentSize      int64  `json:"node_agent_size"`
}

func verifyUpgradeCandidate(args []string, out io.Writer) error {
	usage := errors.New("usage: " + upgradeCandidateUsage)
	flags := flag.NewFlagSet("release verify-upgrade-candidate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var want release.Expectation
	var manifest, signature, archive, key, manifestPin, floor, cp, previous, schema string
	fields := map[string]*string{
		"manifest": &manifest, "signature": &signature, "archive": &archive, "trusted-key": &key,
		"version": &want.Version, "os": &want.OS, "arch": &want.Arch,
		"expected-source-commit": &want.ExpectedSourceCommit, "expected-archive-sha256": &want.ExpectedArchiveSHA256,
		"expected-manifest-sha256": &manifestPin, "min-security-epoch": &floor,
		"cp-release": &cp, "previous-release": &previous, "cp-schema-version": &schema,
	}
	for name, dst := range fields {
		flags.Func(name, "", func(value string) error {
			if *dst != "" || value == "" || strings.HasPrefix(value, "-") {
				return usage
			}
			*dst = value
			return nil
		})
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return usage
	}
	for name, dst := range fields {
		if name != "previous-release" && *dst == "" {
			return usage
		}
	}
	if !decimalEpoch.MatchString(floor) || !decimalEpoch.MatchString(schema) || !sha256Text.MatchString(manifestPin) {
		return usage
	}
	want.MinSecurityEpoch, _ = strconv.Atoi(floor)
	cpSchema, _ := strconv.Atoi(schema)
	if want.MinSecurityEpoch > release.MaxSecurityEpoch || cpSchema < 1 || cpSchema > 9999 ||
		!release.ValidUpgradeWindow(cp, previous) || (want.Version != cp && want.Version != previous) {
		return usage
	}
	pub, err := release.ReadTrustedKey(key)
	if err != nil {
		return errors.New("release trusted key rejected")
	}
	interrupt, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(interrupt, 10*time.Minute)
	defer cancel()
	m, compat, digests, err := release.VerifyWithDigests(ctx, manifest, signature, archive, pub, want)
	if err != nil {
		return fmt.Errorf("release verify-upgrade-candidate failed: %w", err)
	}
	if digests.ManifestSHA256 != manifestPin {
		return errors.New("release differs from the reviewed manifest")
	}
	agent, ok := release.UpgradeNodeAgent(m, compat, cpSchema)
	if !ok {
		return errors.New("release does not meet the node upgrade file and schema requirements")
	}
	receipt := upgradeCandidateReceipt{
		Operation: "verify-upgrade-candidate", Version: m.Version, SourceCommit: m.SourceCommit, KeyID: m.KeyID,
		ManifestSHA256: digests.ManifestSHA256, SignatureSHA256: digests.SignatureSHA256,
		ArchiveSHA256: m.Archive.SHA256, CompatSHA256: compat.SHA256,
		SecurityEpoch: compat.Epoch(), MinSecurityEpoch: want.MinSecurityEpoch,
		CPRelease: cp, PreviousRelease: previous, CPSchemaVersion: cpSchema, CPMinSchemaVersion: compat.Record.CPMinSchemaVersion,
		NodeAgentSHA256: agent.SHA256, NodeAgentSize: agent.Size,
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	if err := json.NewEncoder(out).Encode(receipt); err != nil {
		return errors.New("release verify-upgrade-candidate receipt could not be written")
	}
	return nil
}
