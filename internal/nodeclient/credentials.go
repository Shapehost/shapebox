package nodeclient

import (
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/servicecredentials"
	"strings"
)

const credentialDirectory = "/run/credentials/agents-cloud-node.service"

func credentialPath(path string) bool { return servicecredentials.AllowedPath(path) }
func readNodeSecret(path string) ([]byte, error) {
	if strings.HasPrefix(path, "/run/credentials/") {
		return readCredential(path)
	}
	return config.ReadSecret(path)
}
