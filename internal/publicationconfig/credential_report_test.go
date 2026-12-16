package publicationconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/servicecredentials"
)

func TestPublicationCredentialReport(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "backend.json")
	secret := filepath.Join(dir, "protected.json")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	f := File{Destination: Destination{Version: 1, ID: "lab", Scope: "local", Endpoint: "http://127.0.0.1:8333", Bucket: "ac-snapshot-lab", Prefix: "isolated", Region: "us-east-1", AllowLoopbackHTTP: true, Contract: "s3-conditional-sha256-v1"}, CredentialsFile: secret}
	identity, err := f.Destination.Identity()
	must(err)
	write := func(v File) string {
		t.Helper()
		raw, err := json.Marshal(v)
		must(err)
		must(os.WriteFile(path, raw, 0600))
		return string(raw)
	}
	for _, role := range []string{"", "publisher", "collector"} {
		f.Role = role
		if strings.Contains(write(f), "report_access_key_id_sha256") {
			t.Fatal("disabled report changed backend bytes")
		}
		got, r, read, err := ReadCollectionSettings(path)
		if err != nil || got != identity || r != role || read != nil {
			t.Fatal("legacy configuration required credentials or enabled reporting")
		}
	}
	f.ReportAccessKeyIDSHA256 = true
	f.Role = ""
	write(f)
	if _, _, _, err := ReadCollectionSettings(path); err == nil {
		t.Fatal("report without role allowed")
	}
	f.Role = "collector"
	write(f)
	got, role, read, err := ReadCollectionSettings(path)
	if err != nil || got != identity || role != f.Role || read == nil {
		t.Fatal("report setup accessed missing credentials or changed identity")
	}
	refuse := func() {
		t.Helper()
		if digest, err := read(); err != errUnavailable || digest != "" {
			t.Fatal("invalid configuration exposed evidence or a detailed error")
		}
	}
	refuse()
	check := func(id, key, token string) {
		t.Helper()
		raw, err := json.Marshal(credentials{AccessKeyID: id, SecretAccessKey: key, SessionToken: token})
		must(err)
		must(os.WriteFile(secret, raw, 0600))
		want := sha256.Sum256([]byte(id))
		digest, err := read()
		if err != nil || digest != hex.EncodeToString(want[:]) {
			t.Fatal("report must hash only the decoded access key ID")
		}
	}
	check("ID<one> ", "secret-sentinel", "token-sentinel")
	check("ID<one> ", "changed", "changed")
	check("rotated", "changed", "changed")
	for _, change := range []func(*File){
		func(c *File) { c.Role = "publisher" },
		func(c *File) { c.ReportAccessKeyIDSHA256 = false },
		func(c *File) { c.Destination.Prefix = "other" },
		func(c *File) { c.CredentialsFile = secret + ".other" },
	} {
		other := f
		change(&other)
		write(other)
		refuse()
	}
	write(f)
	must(os.Chmod(secret, 0644))
	refuse()
	must(os.Chmod(secret, 0600))
	for _, bad := range []string{
		`{"access_key_id":"private-sentinel","secret_access_key":""}`,
		`{"access_key_id":"x","secret_access_key":"private-sentinel","extra":false}`,
		`{"access_key_id":"` + strings.Repeat("x", 257) + `","secret_access_key":"private-sentinel"}`,
		strings.Repeat("x", 16385),
	} {
		must(os.WriteFile(secret, []byte(bad), 0600))
		refuse()
	}
	check("rotated", "private-sentinel", "")
	must(os.Rename(secret, secret+".other"))
	must(os.Symlink(secret+".other", secret))
	refuse()
	// Managed names must stay paired. This test never touches systemd's namespace.
	f.CredentialsFile = servicecredentials.PublicationCredentialsPath
	raw := write(f)
	parsed, got, err := ParseFile([]byte(raw))
	if err != nil || parsed != f || got != identity || !validCredentialPair(servicecredentials.PublicationBackendPath, f.CredentialsFile) {
		t.Fatal("managed report setup lost configuration")
	}
	if _, _, _, err := ReadCollectionSettings(path); err == nil {
		t.Fatal("cross-namespace report permitted")
	}
}

func TestPublicationReportOptionStrict(t *testing.T) {
	f := File{Destination: Destination{Version: 1, ID: "lab", Scope: "local", Endpoint: "http://127.0.0.1:8333", Bucket: "ac-snapshot-lab", Prefix: "isolated", Region: "us-east-1", AllowLoopbackHTTP: true, Contract: "s3-conditional-sha256-v1"}, CredentialsFile: "/etc/fixture.json", Role: "publisher"}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	prefix := strings.TrimSuffix(string(raw), "}") + ","
	const option = `"report_access_key_id_sha256":`
	// The install plan embeds File under "source". A strict outer decoder
	// must refuse ambiguity before validating the re-encoded source.
	decodeSource := func(raw string) (File, error) {
		var plan struct {
			Source File `json:"source"`
		}
		err := strict([]byte(`{"source":`+raw+`}`), &plan)
		return plan.Source, err
	}
	for _, bad := range []string{
		option + "null", option + `"true"`, option + "0", `"unknown":true`,
		option + "true," + option + "false", option + "false," + option + "true", option + "false," + option + "false",
		`"REPORT_ACCESS_KEY_ID_SHA256":true`, `"Report_access_key_id_sha256":false`,
		`"report_acceſs_key_id_sha256":true`,
		`"\u0072eport_access_key_id_sha256":true`,
		option + `true,"report_access_key_id_sha\u003256":false`,
		option + `true,"REPORT_ACCESS_KEY_ID_SHA256":false`,
	} {
		if _, err := decodeSource(prefix + bad + "}"); err == nil {
			t.Errorf("embedded source accepted ambiguous reporting option %s", bad)
		}
		if _, _, err := ParseFile([]byte(prefix + bad + "}")); err != errUnavailable {
			t.Errorf("accepted ambiguous reporting option %s", bad)
		}
	}
	for _, role := range []string{"", "unsupported"} {
		candidate := strings.Replace(prefix, `"role":"publisher"`, `"role":"`+role+`"`, 1) + option + "true}"
		if _, err := decodeSource(candidate); err == nil {
			t.Fatal("embedded report accepted without a named role")
		}
	}
	for _, v := range []string{"true", "false"} {
		// Existing case folding for unrelated legacy fields is unchanged.
		candidate := strings.Replace(prefix, `"role"`, `"Role"`, 1) + option + "  " + v + "}"
		parsed, _, err := ParseFile([]byte(candidate))
		embedded, decodeErr := decodeSource(candidate)
		if decodeErr != nil || embedded != parsed {
			t.Fatal("embedded and standalone options differ")
		}
		if err != nil || parsed.ReportAccessKeyIDSHA256 != (v == "true") || parsed.Role != f.Role {
			t.Fatal("valid option or legacy field refused", err)
		}
	}
}
