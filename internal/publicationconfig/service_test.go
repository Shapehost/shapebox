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

func TestManagedCARequiresBoundServiceCredentials(t *testing.T) {
	d := Destination{Version: 1, ID: "lab", Scope: "independent_unqualified", Endpoint: "https://storage.example", Bucket: "ac-snapshot-lab", Prefix: "isolated", Region: "us-east-1", Contract: "s3-conditional-sha256-v1"}
	rawCA := []byte("test")
	digest := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	f := File{Destination: d, CredentialsFile: servicecredentials.PublicationCredentialsPath, CAFile: servicecredentials.PublicationCAPath, ManagedCASHA256: digest}
	raw, _ := json.Marshal(f)
	if _, _, err := ParseFile(raw); err != nil || !validCAFile(f, servicecredentials.PublicationBackendPath) || validCAFile(f, "/etc/source/backend.json") {
		t.Fatal("unexpected service CA binding", err)
	}
	if !matchesManagedCA(rawCA, digest) || matchesManagedCA([]byte("drift"), digest) || matchesManagedCA(nil, digest) {
		t.Fatal("unexpected digest check")
	}
	for name, mutate := range map[string]func(*File){
		"missing digest":  func(v *File) { v.ManagedCASHA256 = "" },
		"invalid digest":  func(v *File) { v.ManagedCASHA256 = strings.Repeat("x", 64) },
		"missing CA":      func(v *File) { v.CAFile = "" },
		"foreign CA":      func(v *File) { v.CAFile = "/run/credentials/foreign/publication-ca.pem" },
		"operator CA":     func(v *File) { v.CAFile = "/etc/source/storage-ca.pem"; v.ManagedCASHA256 = "" },
		"operator secret": func(v *File) { v.CredentialsFile = "/etc/source/storage-secret.json" },
		"operator digest": func(v *File) {
			v.CAFile = "/etc/source/storage-ca.pem"
			v.CredentialsFile = "/etc/source/storage-secret.json"
		},
		"secret alias": func(v *File) { v.CAFile = v.CredentialsFile },
	} {
		t.Run(name, func(t *testing.T) {
			bad := f
			mutate(&bad)
			raw, _ := json.Marshal(bad)
			if _, _, err := ParseFile(raw); err == nil {
				t.Fatal("unbound CA accepted")
			}
		})
	}
}
