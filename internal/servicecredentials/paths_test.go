package servicecredentials

import "testing"

func TestFixedCredentialPaths(t *testing.T) {
	for _, p := range []string{PublicationBackendPath, PublicationCredentialsPath, Directory + "/ticket", Directory + "/node.json", Directory + "/node-ca.pem", Directory + "/server-ca.pem"} {
		if !AllowedPath(p) {
			t.Fatal(p)
		}
	}
	for _, p := range []string{PublicationCAPath, "/run/credentials/foreign/publication-backend.json", "/run/credentials/foreign/publication-ca.pem", Directory + "/unknown", Directory + "/../ticket", Directory + "/publication-backend.json/", "/tmp/ticket"} {
		if AllowedPath(p) {
			t.Fatal(p)
		}
		if _, e := Read(p); e == nil {
			t.Fatal("foreign namespace accepted")
		}
	}
}
