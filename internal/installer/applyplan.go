package installer

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"time"

	protected "github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

type ApplyPlan struct {
	Version          int       `json:"version"`
	CreatedAt        time.Time `json:"created_at"`
	Config           Config    `json:"config"`
	ConfigDigest     string    `json:"config_sha256"`
	Snapshot         Snapshot  `json:"snapshot"`
	Agent            Artifact  `json:"agent"`
	NodeConfigSource string    `json:"node_config_source"`
	NodeConfigSHA256 string    `json:"node_config_sha256"`
	ServerCA         Artifact  `json:"server_ca"`
	NodeCA           Artifact  `json:"node_ca"`
	UnitSHA256       string    `json:"unit_sha256"`
	ProposedActions  []string  `json:"proposed_actions"`
	Digest           string    `json:"plan_sha256"`
}

func digestBytes(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
func BuildApplyPlan(ctx context.Context, c Config, s Snapshot) (ApplyPlan, error) {
	base, err := BuildPlan(c, s)
	if err != nil {
		return ApplyPlan{}, err
	}
	c = base.Config
	if s.Status != "PreflightPassed" || c.NodeConfigFile == "" || !safeUnitPath(c.DataDir) {
		return ApplyPlan{}, errors.New("apply planning requires passed preflight, node config and systemd-safe data path")
	}
	var agent Artifact
	for _, a := range c.Artifacts {
		if a.Kind == "node-agent" {
			agent = a
		}
	}
	if agent.Kind == "" {
		return ApplyPlan{}, errors.New("pinned node-agent required")
	}
	if _, err = safePath(c.NodeConfigFile, false); err != nil {
		return ApplyPlan{}, err
	}
	b, err := protected.ReadSecret(c.NodeConfigFile)
	if err != nil {
		return ApplyPlan{}, err
	}
	var nc nodeclient.Config
	if err = decodeStrict(b, &nc); err != nil {
		return ApplyPlan{}, err
	}
	if err = nc.Validate(); err != nil {
		return ApplyPlan{}, err
	}
	// These JSON fields are endpoint/path metadata only. Never read or hash the ticket.
	p := ApplyPlan{Version: 2, CreatedAt: time.Now().UTC(), Config: c, ConfigDigest: base.ConfigDigest, Snapshot: s, Agent: agent, NodeConfigSource: c.NodeConfigFile, NodeConfigSHA256: digestBytes(b)}
	for _, item := range []struct {
		path, kind string
		target     *Artifact
	}{{nc.ServerCAFile, "server-ca", &p.ServerCA}, {nc.NodeCAFile, "node-ca", &p.NodeCA}} {
		hash, size, e := hashArtifact(ctx, item.path)
		if e != nil {
			return ApplyPlan{}, e
		}
		if size > 16384 {
			return ApplyPlan{}, errors.New("CA exceeds bound")
		}
		pem, e := readPublicPlanInput(item.path, 16384)
		if e != nil {
			return ApplyPlan{}, e
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) || digestBytes(pem) != hash {
			return ApplyPlan{}, errors.New("invalid or changed public CA")
		}
		*item.target = Artifact{Kind: item.kind, Path: item.path, SHA256: hash}
	}
	unit, err := NodeUnit(p)
	if err != nil {
		return ApplyPlan{}, err
	}
	p.UnitSHA256 = digestBytes(unit)
	p.ProposedActions = proposedApplyActions(p)
	p.Digest, err = applyPlanDigest(p)
	return p, err
}
func applyPlanDigest(p ApplyPlan) (string, error) { p.Digest = ""; return hashJSON(p) }
func ValidateApplyPlan(p ApplyPlan) error {
	if p.Version != 2 || p.CreatedAt.IsZero() || p.Snapshot.Status != "PreflightPassed" {
		return errors.New("only version2 passed plans may apply")
	}
	base, err := BuildPlan(p.Config, p.Snapshot)
	if err != nil {
		return err
	}
	if base.ConfigDigest != p.ConfigDigest || p.NodeConfigSource == "" || p.NodeConfigSource != p.Config.NodeConfigFile || !validDigest(p.NodeConfigSHA256) {
		return errors.New("apply configuration binding mismatch")
	}
	found := false
	for _, a := range p.Config.Artifacts {
		if a == p.Agent && a.Kind == "node-agent" {
			found = true
		}
	}
	if !found {
		return errors.New("apply agent binding mismatch")
	}
	for _, a := range []Artifact{p.ServerCA, p.NodeCA} {
		if !filepath.IsAbs(a.Path) || filepath.Clean(a.Path) != a.Path || !validDigest(a.SHA256) {
			return errors.New("invalid CA pin")
		}
	}
	if p.ServerCA.Kind != "server-ca" || p.NodeCA.Kind != "node-ca" {
		return errors.New("invalid CA kind")
	}
	unit, err := NodeUnit(p)
	if err != nil || digestBytes(unit) != p.UnitSHA256 {
		return errors.New("unit digest mismatch")
	}
	if !reflect.DeepEqual(p.ProposedActions, proposedApplyActions(p)) {
		return errors.New("apply actions mismatch")
	}
	digest, err := applyPlanDigest(p)
	if err != nil || !validDigest(p.Digest) || digest != p.Digest {
		return errors.New("apply plan digest mismatch")
	}
	return nil
}
func WriteApplyPlan(path string, p ApplyPlan) error {
	if err := ValidateApplyPlan(p); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return writeExclusivePlan(path, append(b, '\n'))
}
func writeExclusivePlan(path string, b []byte) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(b) > maxPlanBytes {
		return errors.New("invalid plan path or size")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	err = dir.Sync()
	closeErr = dir.Close()
	if err != nil {
		return err
	}
	return closeErr
}
func ReadApplyPlan(path string) (ApplyPlan, error) {
	var p ApplyPlan
	b, err := protected.ReadSecret(path)
	if err != nil {
		return p, err
	}
	if err = decodeStrict(b, &p); err != nil {
		return p, err
	}
	return p, ValidateApplyPlan(p)
}

func proposedApplyActions(p ApplyPlan) []string {
	actions := []string{
		"Re-observe host identity, data mount/device/inode, prerequisites and pinned input hashes before mutation.",
		"Journal owned changes under " + p.Config.DataDir + "/install-journal.",
		"Install pinned node-agent at " + NodeReleaseRoot + "/" + p.Agent.SHA256 + "/node-agent.",
		"Provision /etc/agents-cloud-node/node.json, server-ca.pem and node-ca.pem; copy protected enrollment-token there without publishing its contents or digest.",
		"Create private agent identity/sequence state at " + p.Config.DataDir + "/node-agent.",
		"Install and verify " + NodeUnitPath + "; reload systemd.",
	}
	if p.Config.EnableService {
		actions = append(actions, "Enable agents-cloud-node.service at boot.")
	} else {
		actions = append(actions, "Leave boot enablement unchanged; do not enable agents-cloud-node.service.")
	}
	return append(actions, "Start agents-cloud-node.service and inspect its local process state; enrollment and Ready require separate evidence.")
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
