// Package servicecredentials reads the fixed root-owned systemd credential namespace.
package servicecredentials

const Directory = "/run/credentials/shapebox-node.service"
const PublicationBackendPath = Directory + "/publication-backend.json"
const PublicationCredentialsPath = Directory + "/publication-credentials.json"
const PublicationCAPath = Directory + "/publication-ca.pem"

func AllowedPath(path string) bool {
	switch path {
	case Directory + "/node.json", Directory + "/ticket", Directory + "/server-ca.pem", Directory + "/node-ca.pem", PublicationBackendPath, PublicationCredentialsPath:
		return true
	}
	return false
}
