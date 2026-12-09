package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/streamlimit"
)

func TestStreamSharesDefaultAndValidated(t *testing.T) {
	base := Config{Listen: "127.0.0.1:8443", ExternalOrigin: "http://127.0.0.1:8443", DatabaseURLFile: "/private/db", DevLoopback: true}
	raw, _ := json.Marshal(base)
	if strings.Contains(string(raw), "stream_shares") || base.Validate() != nil || base.StreamShares() != streamlimit.DefaultShares() {
		t.Fatal("omitted shares must default safely")
	}
	ok := base
	ok.Streams = &StreamSharesConfig{UserPercent: 10, ProjectPercent: 100}
	if e := ok.Validate(); e != nil || ok.StreamShares() != (streamlimit.Shares{UserPercent: 10, ProjectPercent: 100}) {
		t.Fatal(e)
	}
	for _, s := range []StreamSharesConfig{{}, {UserPercent: 0, ProjectPercent: 50}, {UserPercent: 60, ProjectPercent: 50}, {UserPercent: 25, ProjectPercent: 101}} {
		bad := base
		v := s
		bad.Streams = &v
		if bad.Validate() == nil {
			t.Fatal("accepted", s)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if e := os.WriteFile(path, []byte(`{"listen":"127.0.0.1:8443","external_origin":"http://127.0.0.1:8443","database_url_file":"/private/db","dev_loopback":true,"stream_shares":{"user_percent":20,"project_percent":40,"extra":1}}`), 0o600); e != nil {
		t.Fatal(e)
	}
	if _, e := Load(path); e == nil {
		t.Fatal("unknown stream share field accepted")
	}
}
