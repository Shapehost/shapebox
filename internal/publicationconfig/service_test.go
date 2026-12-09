package publicationconfig

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/servicecredentials"
	"strings"
	"testing"
)

func TestServicePairIdentityAndCredentialSeparation(t *testing.T) {
	d := Destination{Version: 1, ID: "lab", Scope: "local", Endpoint: "http://127.0.0.1:8333", Bucket: "ac-snapshot-lab", Prefix: "isolated", Region: "us-east-1", AllowLoopbackHTTP: true, Contract: "s3-conditional-sha256-v1"}
	before, e := d.Identity()
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(File{Destination: d, CredentialsFile: servicecredentials.PublicationCredentialsPath})
	f, id, e := ParseFile(raw)
	if e != nil || id != before || f.CredentialsFile != servicecredentials.PublicationCredentialsPath {
		t.Fatal("parse needs no secret", e)
	}
	if !validCredentialPair(servicecredentials.PublicationBackendPath, f.CredentialsFile) {
		t.Fatal("valid pair rejected")
	}
	for _, pair := range [][2]string{{"/tmp/backend", f.CredentialsFile}, {servicecredentials.PublicationBackendPath, "/tmp/secret"}, {servicecredentials.PublicationBackendPath, servicecredentials.Directory + "/ticket"}, {"/run/credentials/foreign/publication-backend.json", f.CredentialsFile}, {"/tmp/same", "/tmp/same"}} {
		if validCredentialPair(pair[0], pair[1]) {
			t.Fatal("crossnamespace pair accepted")
		}
	}
	for _, b := range [][]byte{nil, []byte(`{"access_key_id":"private-sentinel","secret_access_key":""}`), []byte(strings.Repeat("x", 16385))} {
		e := ValidateCredentials(b)
		if e == nil || strings.Contains(e.Error(), "private-sentinel") {
			t.Fatal("credential validation")
		}
	}
	if e := ValidateCredentials([]byte(`{"access_key_id":"test","secret_access_key":"test"}`)); e != nil {
		t.Fatal(e)
	}
	if _, _, e := ParseFile(append(raw, []byte(` {}`)...)); e == nil {
		t.Fatal("trailing backend accepted")
	}
}
