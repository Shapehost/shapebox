package nodeclient

import (
	"github.com/ccycv/agents-cloud/internal/config"
	"github.com/ccycv/agents-cloud/internal/servicecredentials"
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
