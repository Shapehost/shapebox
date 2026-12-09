package serviceinstall

import (
	"encoding/json"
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
	if e = validatePublicationSource(p); e != nil {
		return nil, e
	}
	return p, nil
}
func validatePublicationSource(p *PublicationPlan) error {
	// The managed installer does not yet stage a pinned CA bundle; refuse rather
	// than emit a node configuration that points at an unstaged operator path.
	if p.Source.CAFile != "" {
		return errors.New("managed publication installer does not stage pinned CA bundles")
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
	b, _ := json.MarshalIndent(source, "", "  ")
	return b
}
func publicationInputFiles(p *PublicationPlan) ([]inputFile, error) {
	if p == nil {
		return nil, nil
	}
	b, e := readPinned(p.Backend, maxJSON)
	if e != nil {
		return nil, e
	}
	source, identity, e := publicationconfig.ParseFile(b)
	if e != nil || source != p.Source || !samePublicationDestination(identity, p.Identity) {
		return nil, errors.New("publication source changed")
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
	return publicationFiles(p, secret), nil
}
func publicationFiles(p *PublicationPlan, secret []byte) []inputFile {
	return []inputFile{{configRoot + "/publication-backend.json", generatedPublicationBackend(p), 0600, false}, {configRoot + "/publication-credentials.json", secret, 0600, true}}
}

// Enabled is process-local admission policy (json:"-"), not destination identity.
// Plans bind exactly the three persisted destination identity fields.
func samePublicationDestination(a, b machines.PublicationBackend) bool {
	return a.ID == b.ID && a.ConfigSHA256 == b.ConfigSHA256 && a.Scope == b.Scope
}
