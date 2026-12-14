package serviceinstall

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	protected "github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/publicationconfig"
	"github.com/shapehost/shapebox/internal/servicecredentials"
	"strings"
)

type PublicationConfig struct {
	BackendFile string `json:"backend_file"`
}

// Source contains destination metadata and a credential path, never secret bytes
// or a credential digest. Secret content is resolved only during fresh apply.
type PublicationPlan struct {
	Backend  Pin                         `json:"backend"`
	Source   publicationconfig.File      `json:"source"`
	Identity machines.PublicationBackend `json:"identity"`
	CA       *Pin                        `json:"ca,omitempty"`
}

func buildPublicationPlan(c PublicationConfig) (*PublicationPlan, error) {
	pin, e := pinPrivate(c.BackendFile)
	if e != nil {
		return nil, e
	}
	b, e := readPinned(pin, maxJSON)
	if e != nil {
		return nil, e
	}
	source, identity, e := publicationconfig.ParseFile(b)
	if e != nil {
		return nil, e
	}
	p := &PublicationPlan{Backend: pin, Source: source, Identity: identity}
	if source.CAFile != "" {
		ca, err := readPublicationCA(source.CAFile)
		if err != nil {
			return nil, err
		}
		p.CA = &Pin{Path: source.CAFile, SHA256: hash(ca)}
	}
	if e = validatePublicationSource(p); e != nil {
		return nil, e
	}
	return p, nil
}
func validatePublicationSource(p *PublicationPlan) error {
	if (p.CA != nil) != (p.Source.CAFile != "") ||
		(p.CA != nil && (p.CA.Path != p.Source.CAFile || !validHash(p.CA.SHA256) ||
			!validPublicationCAPath(p.CA.Path) || p.CA.Path == p.Backend.Path)) {
		return errors.New("invalid publication CA binding")
	}
	if !safePathText(p.Backend.Path) || !validHash(p.Backend.SHA256) || !safePathText(p.Source.CredentialsFile) || p.Source.CredentialsFile == p.Backend.Path || strings.HasPrefix(p.Source.CredentialsFile, "/run/credentials/") || strings.HasPrefix(p.Backend.Path, "/run/credentials/") {
		return errors.New("invalid publication source binding")
	}
	b, e := json.Marshal(p.Source)
	if e != nil {
		return e
	}
	_, identity, e := publicationconfig.ParseFile(b)
	if e != nil || !samePublicationDestination(identity, p.Identity) {
		return errors.New("publication destination identity mismatch")
	}
	if p.CA != nil && len(generatedPublicationBackend(p)) > 16384 {
		return errors.New("generated publication backend exceeds credential limit")
	}
	return nil
}
func validatePublicationPlan(p Plan) error {
	if p.Config.Publication == nil {
		if p.Publication != nil {
			return errors.New("unexpected publication plan")
		}
		return nil
	}
	if p.Publication == nil || p.Config.Runtime == nil || p.RuntimeTrust == nil || p.Config.Publication.BackendFile != p.Publication.Backend.Path {
		return errors.New("managed publication requires bound runtime and source")
	}
	return validatePublicationSource(p.Publication)
}
func validatePublicationNode(p Plan, c nodeclient.Config) error {
	if p.Publication == nil {
		if c.PublicationReconciliation {
			return errors.New("publication worker requires managed installer backend")
		}
		return nil
	}
	if !c.PublicationReconciliation || c.PublicationBackendFile != p.Publication.Backend.Path || c.ExpectedNodeID == "" {
		return errors.New("publication node configuration mismatch")
	}
	return nil
}
func generatedPublicationBackend(p *PublicationPlan) []byte {
	source := p.Source
	source.CredentialsFile = servicecredentials.PublicationCredentialsPath
	if p.CA != nil {
		source.CAFile = servicecredentials.PublicationCAPath
		source.ManagedCASHA256 = p.CA.SHA256
	}
	b, _ := json.MarshalIndent(source, "", "  ")
	return b
}
func publicationInputFiles(p *PublicationPlan) ([]inputFile, error) {
	if p == nil {
		return nil, nil
	}
	if e := validatePublicationSource(p); e != nil {
		return nil, e
	}
	b, e := readPinned(p.Backend, maxJSON)
	if e != nil {
		return nil, e
	}
	source, identity, e := publicationconfig.ParseFile(b)
	if e != nil || source != p.Source || !samePublicationDestination(identity, p.Identity) {
		return nil, errors.New("publication source changed")
	}
	var ca []byte
	if p.CA != nil {
		ca, e = readPublicationCA(p.CA.Path)
		if e != nil || hash(ca) != p.CA.SHA256 {
			return nil, errors.New("publication CA changed or unavailable")
		}
	}
	if e = rootPath(source.CredentialsFile, false); e != nil {
		return nil, e
	}
	secret, e := protected.ReadSecret(source.CredentialsFile)
	if e != nil {
		return nil, e
	}
	if e = publicationconfig.ValidateCredentials(secret); e != nil {
		return nil, e
	}
	files := publicationFiles(p, secret)
	if p.CA != nil {
		files = append(files, inputFile{publicationCAPath, ca, 0600, false})
	}
	return files, nil
}
func publicationFiles(p *PublicationPlan, secret []byte) []inputFile {
	return []inputFile{{configRoot + "/publication-backend.json", generatedPublicationBackend(p), 0600, false}, {configRoot + "/publication-credentials.json", secret, 0600, true}}
}

// Enabled is process-local admission policy (json:"-"), not destination identity.
// Plans bind exactly the three persisted destination identity fields.
func samePublicationDestination(a, b machines.PublicationBackend) bool {
	return a.ID == b.ID && a.ConfigSHA256 == b.ConfigSHA256 && a.Scope == b.Scope
}

const publicationCAPath = configRoot + "/publication-ca.pem"

func validPublicationCAPath(path string) bool {
	return safePathText(path) && path != "/run/credentials" && !strings.HasPrefix(path, "/run/credentials/") &&
		path != configRoot && !strings.HasPrefix(path, configRoot+"/")
}

func readPublicationCA(path string) ([]byte, error) {
	if !validPublicationCAPath(path) || rootPath(path, false) != nil {
		return nil, errors.New("invalid publication CA path")
	}
	raw, err := protected.ReadSecret(path)
	if err != nil || !validPublicationCA(raw) {
		return nil, errors.New("invalid publication CA bundle")
	}
	return raw, nil
}

// Only certificate bytes may reach a hash-bearing plan pin or receipt.
// pem.Decode can skip unrelated content, so delimit each block first.
func validPublicationCA(raw []byte) bool {
	const begin = "-----BEGIN CERTIFICATE-----"

	if len(raw) > 16384 {
		return false
	}
	count := 0
	for {
		raw = bytes.TrimLeft(raw, " \t\r\n")
		if len(raw) == 0 {
			return count > 0
		}
		if count >= 16 || !bytes.HasPrefix(raw, []byte(begin)) {
			return false
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			bytes.Count(raw[:len(raw)-len(rest)], []byte(begin)) != 1 {
			return false
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA || !cert.BasicConstraintsValid ||
			(cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0) {
			return false
		}
		count++
		raw = rest
	}
}
