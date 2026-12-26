package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/shapehost/shapebox/internal/userclient"
)

// Submit a detached signature under an existing login. Never load a signing
// key or obtain the reviewed digest from the issuer's statement.
func userTeardownApprovalCommand(args []string, out io.Writer) error {
	usage := errors.New("usage: shapebox user teardown-approve --origin HTTPS --state-dir PATH --ca-file PATH --statement PATH --statement-sha256 HEX --public-key HEX --signature PATH")
	invalid := errors.New("invalid teardown approval inputs")
	flags := flag.NewFlagSet("teardown-approve", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var cfg userclient.Config
	var statementPath, signaturePath, digest, public string
	for name, dst := range map[string]*string{
		"origin": &cfg.Origin, "state-dir": &cfg.StateDirectory, "ca-file": &cfg.CAFile,
		"statement": &statementPath, "signature": &signaturePath, "statement-sha256": &digest, "public-key": &public,
	} {
		flags.Func(name, "", func(value string) error {
			if *dst != "" || value == "" || strings.HasPrefix(value, "-") {
				return usage
			}
			*dst = value
			return nil
		})
	}
	if flags.Parse(args) != nil || flags.NArg() != 0 || flags.NFlag() != 7 || !strings.HasPrefix(cfg.Origin, "https://") ||
		!caSHA256Pattern.MatchString(public) || !caSHA256Pattern.MatchString(digest) {
		return usage
	}
	for _, path := range []string{cfg.StateDirectory, cfg.CAFile} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
			return usage
		}
	}
	info, err := os.Lstat(cfg.StateDirectory)
	if err != nil || !info.IsDir() {
		return invalid
	}
	raw, err := readOwnedFileBounds(statementPath, 1, 16<<10, 0077, invalid)
	if err != nil {
		return invalid
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != digest {
		return invalid
	}
	sig, err := readOwnedFileBounds(signaturePath, ed25519.SignatureSize, ed25519.SignatureSize, 0077, invalid)
	if err != nil {
		return invalid
	}
	defer clear(sig)
	pub, err := hex.DecodeString(public)
	if err != nil || !ed25519.Verify(pub, raw, sig) {
		return invalid
	}
	client, err := userclient.Open(cfg)
	if err != nil {
		return invalid
	}
	defer client.Close()
	parent, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(parent, 40*time.Second)
	defer cancel()
	err = client.ApproveTeardownExport(ctx, raw, digest, [32]byte(pub), func(context.Context, []byte) ([]byte, error) { return sig, nil })
	if err != nil {
		return errors.New("teardown approval unconfirmed, check the review before resubmitting")
	}
	result := "{\"accepted\":true,\"statement_sha256\":\"" + digest + "\"}\n"
	if n, err := io.WriteString(out, result); err != nil || n != len(result) {
		return errors.New("teardown approval accepted but receipt output failed")
	}
	return nil
}
