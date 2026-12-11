package installer

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	protected "github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

// NodeInputs are the node-agent inputs a split-service plan pins
// (serviceinstall.BuildPlan): the normalized installer configuration, the
// pinned node-agent artifact, the protected node configuration and the two
// public CAs it names, each by SHA-256. Building them installs nothing.
type NodeInputs struct {
	Config           Config
	Agent            Artifact
	NodeConfigSource string
	NodeConfigSHA256 string
	ServerCA         Artifact
	NodeCA           Artifact
}

func digestBytes(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }

// PinNodeInputs validates a passed preflight snapshot against its
// configuration and pins the node-agent inputs. It refuses what the split
// installation cannot install: a snapshot that did not pass, no node
// configuration, a data path systemd unit files cannot carry verbatim, no
// pinned node-agent, an invalid node configuration, or a CA that is not a
// bounded, unchanged PEM certificate set. The enrollment ticket the node
// configuration names is never read or hashed here.
func PinNodeInputs(ctx context.Context, c Config, s Snapshot) (NodeInputs, error) {
	base, err := BuildPlan(c, s)
	if err != nil {
		return NodeInputs{}, err
	}
	c = base.Config
	if s.Status != "PreflightPassed" || c.NodeConfigFile == "" || !safeUnitPath(c.DataDir) {
		return NodeInputs{}, errors.New("apply planning requires passed preflight, node config and systemd-safe data path")
	}
	var agent Artifact
	for _, a := range c.Artifacts {
		if a.Kind == "node-agent" {
			agent = a
		}
	}
	if agent.Kind == "" {
		return NodeInputs{}, errors.New("pinned node-agent required")
	}
	if _, err = safePath(c.NodeConfigFile, false); err != nil {
		return NodeInputs{}, err
	}
	b, err := protected.ReadSecret(c.NodeConfigFile)
	if err != nil {
		return NodeInputs{}, err
	}
	var nc nodeclient.Config
	if err = decodeStrict(b, &nc); err != nil {
		return NodeInputs{}, err
	}
	if err = nc.Validate(); err != nil {
		return NodeInputs{}, err
	}
	in := NodeInputs{Config: c, Agent: agent, NodeConfigSource: c.NodeConfigFile, NodeConfigSHA256: digestBytes(b)}
	for _, item := range []struct {
		path, kind string
		target     *Artifact
	}{{nc.ServerCAFile, "server-ca", &in.ServerCA}, {nc.NodeCAFile, "node-ca", &in.NodeCA}} {
		hash, size, e := hashArtifact(ctx, item.path)
		if e != nil {
			return NodeInputs{}, e
		}
		if size > 16384 {
			return NodeInputs{}, errors.New("CA exceeds bound")
		}
		pem, e := readPublicPlanInput(item.path, 16384)
		if e != nil {
			return NodeInputs{}, e
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) || digestBytes(pem) != hash {
			return NodeInputs{}, errors.New("invalid or changed public CA")
		}
		*item.target = Artifact{Kind: item.kind, Path: item.path, SHA256: hash}
	}
	return in, nil
}

// safeUnitPath reports whether path can stand verbatim in a systemd unit
// file: clean, absolute, not "/", and only characters that need no escaping.
func safeUnitPath(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return false
	}
	for _, c := range path {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/_.-", c)) {
			return false
		}
	}
	return true
}

func readPublicPlanInput(path string, limit int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		return nil, errors.New("public input must be regular")
	}
	f, err := openArtifact(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) {
		return nil, errors.New("public input must remain regular")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("public input exceeds bound")
	}
	return b, nil
}
