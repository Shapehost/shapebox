package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"path/filepath"

	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

// executionKeyIdentity is the only output of the execution-key commands. It is
// public: public_key is the value a node's runtime trust document and the
// control plane's execution_retired_public_keys use (unpadded base64url Ed25519),
// and key_id is the key_id carried by every grant this key signs.
type executionKeyIdentity struct {
	PublicKey string `json:"public_key"`
	KeyID     string `json:"key_id"`
}

func executionKeyFlags(name string, args []string) (string, error) {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("key-file", "", "absolute execution signing key path")
	if flags.Parse(args) != nil || flags.NArg() != 0 {
		return "", errors.New("usage: shapebox " + name + " --key-file ABSOLUTE_PATH")
	}
	if !filepath.IsAbs(*path) || filepath.Clean(*path) != *path {
		return "", errors.New("clean absolute --key-file required")
	}
	return *path, nil
}

// executionKeyInit creates the control plane's execution signing key: an Ed25519
// PKCS#8 PEM private key, the exact format execution_signing_key_file expects.
// The key is written exclusively (0600) under a protected parent that is not in
// a Git work tree; only the public identity is printed. It never replaces an
// existing file.
func executionKeyInit(args []string, out io.Writer) error {
	path, err := executionKeyFlags("execution-key-init", args)
	if err != nil {
		return err
	}
	keyPEM, err := executiongrant.GenerateKey()
	if err != nil {
		return errors.New("execution key generation failed")
	}
	defer clear(keyPEM)
	signer, err := executiongrant.NewSigner(keyPEM)
	if err != nil {
		return errors.New("execution key generation failed")
	}
	if err = cprecovery.CreatePrivateFile(path, keyPEM); err != nil {
		// The reason is fixed text from the guard and never contains key bytes.
		return errors.New("execution key not created: " + err.Error())
	}
	return json.NewEncoder(out).Encode(executionKeyIdentity{signer.PublicKey(), signer.KeyID()})
}

// executionKeyPublic derives the public identity of an existing protected key
// through the same checks the control plane applies when it loads the key.
func executionKeyPublic(args []string, out io.Writer) error {
	path, err := executionKeyFlags("execution-key-public", args)
	if err != nil {
		return err
	}
	signer, err := executiongrant.LoadSigner(path)
	if err != nil {
		return errors.New("execution key must be a private Ed25519 PKCS#8 PEM file owned by the effective user")
	}
	return json.NewEncoder(out).Encode(executionKeyIdentity{signer.PublicKey(), signer.KeyID()})
}
