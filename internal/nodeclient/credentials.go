package nodeclient

import (
	"github.com/ccycv/agents-cloud/internal/config"
	"strings"
)

const credentialDirectory = "/run/credentials/agents-cloud-node.service"

func credentialPath(path string) bool {
	switch path {
	case credentialDirectory + "/node.json", credentialDirectory + "/ticket", credentialDirectory + "/server-ca.pem", credentialDirectory + "/node-ca.pem":
		return true
	}
	return false
}
func readNodeSecret(path string) ([]byte, error) {
	if strings.HasPrefix(path, "/run/credentials/") {
		return readCredential(path)
	}
	return config.ReadSecret(path)
}
