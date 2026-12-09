// Package installer provides read-only host qualification and reviewable plans.
package installer

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"

	protected "github.com/shapehost/shapebox/internal/config"
)

type Artifact struct {
	Kind   string `json:"kind"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type Config struct {
	EnableService  bool       `json:"enable_service,omitempty"`
	DataDir        string     `json:"data_dir"`
	Artifacts      []Artifact `json:"artifacts"`
	MinMemoryBytes uint64     `json:"min_memory_bytes"`
	MinDiskBytes   uint64     `json:"min_disk_bytes"`
	NodeConfigFile string     `json:"node_config_file,omitempty"`
}

func LoadConfig(path string) (Config, error) {
	var c Config
	b, err := protected.ReadSecret(path)
	if err != nil {
		return c, err
	}
	if err = decodeStrict(b, &c); err != nil {
		return c, err
	}
	return normalize(c)
}
func decodeStrict(b []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if d.Decode(&struct{}{}) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}
func normalize(c Config) (Config, error) {
	if !filepath.IsAbs(c.DataDir) || filepath.Clean(c.DataDir) == "/" || filepath.Clean(c.DataDir) != c.DataDir {
		return c, errors.New("data_dir must be a clean absolute non-root path")
	}
	if c.NodeConfigFile != "" && (!filepath.IsAbs(c.NodeConfigFile) || filepath.Clean(c.NodeConfigFile) != c.NodeConfigFile) {
		return c, errors.New("node_config_file must be an absolute clean path")
	}
	if c.MinMemoryBytes == 0 || c.MinDiskBytes == 0 {
		return c, errors.New("explicit positive operator-selected memory/disk thresholds required")
	}
	if len(c.Artifacts) == 0 || len(c.Artifacts) > 16 {
		return c, errors.New("one to sixteen pinned artifacts required")
	}
	kinds := map[string]bool{}
	paths := map[string]bool{}
	for _, a := range c.Artifacts {
		if len(a.Kind) == 0 || len(a.Kind) > 64 || strings.ContainsAny(a.Kind, " \t\n\r/") || kinds[a.Kind] {
			return c, errors.New("artifact kinds must be distinct identifiers")
		}
		if !filepath.IsAbs(a.Path) || filepath.Clean(a.Path) != a.Path || paths[a.Path] {
			return c, errors.New("artifact paths must be distinct absolute clean paths")
		}
		if !validDigest(a.SHA256) {
			return c, errors.New("artifact SHA256 must be lowercase hex")
		}
		kinds[a.Kind] = true
		paths[a.Path] = true
	}
	return c, nil
}
func validDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && strings.ToLower(s) == s
}
