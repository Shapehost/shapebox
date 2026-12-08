package serviceinstall

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/publicationconfig"
	"github.com/shapehost/shapebox/internal/servicecredentials"
	"strings"
	"testing"
)

func publicationPlanFixture(t *testing.T) Plan {
	t.Helper()
	p := fixturePlan()
	d := publicationconfig.Destination{Version: 1, ID: "lab", Scope: "local", Endpoint: "http://127.0.0.1:8333", Bucket: "agents-cloud", Prefix: "lab/test", Region: "us-east-1", AllowLoopbackHTTP: true, Contract: "s3-conditional-sha256-v1"}
	source := publicationconfig.File{Destination: d, CredentialsFile: "/etc/source/storage-secret.json"}
	raw, _ := json.Marshal(source)
	_, identity, e := publicationconfig.ParseFile(raw)
	if e != nil {
		t.Fatal(e)
	}
	p.Publication = &PublicationPlan{Backend: Pin{"/etc/source/backend.json", hash(raw)}, Source: source, Identity: identity}
	p.Config.Publication = &PublicationConfig{p.Publication.Backend.Path}
	p.Config.Runtime = &RuntimeConfig{TrustFile: "/etc/source/runtime.json", Capacity: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 3072}}
	p.RuntimeTrust = &Pin{p.Config.Runtime.TrustFile, strings.Repeat("b", 64)}
	p.SmokeProfile = &Pin{"/etc/source/profile.json", strings.Repeat("c", 64)}
	p.Config.SmokeProfileFile = p.SmokeProfile.Path
	p.NodeUnit, p.HelperUnit = renderUnits(p)
	p.ProposedActions = actions(p)
	p.Digest = planHash(p)
	return p
}
func TestPublicationInstallBindingsAndLegacy(t *testing.T) {
	legacy := fixturePlan()
	b, _ := json.Marshal(legacy)
	if strings.Contains(string(b), "publication") {
		t.Fatal("legacy plan changed")
	}
	p := publicationPlanFixture(t)
	if e := ValidatePlan(p); e != nil {
		t.Fatal(e)
	}
	c := nodeclient.Config{ExpectedNodeID: strings.Repeat("a", 32), PublicationReconciliation: true, PublicationBackendFile: p.Publication.Backend.Path}
	if e := validatePublicationNode(p, c); e != nil {
		t.Fatal(e)
	}
	for _, mut := range []func(*nodeclient.Config){func(c *nodeclient.Config) { c.ExpectedNodeID = "" }, func(c *nodeclient.Config) { c.PublicationReconciliation = false }, func(c *nodeclient.Config) { c.PublicationBackendFile = "/etc/foreign.json" }} {
		bad := c
		mut(&bad)
		if validatePublicationNode(p, bad) == nil {
			t.Fatal("unbound node accepted")
		}
	}
	if validatePublicationNode(legacy, c) == nil {
		t.Fatal("unmanaged publication source accepted")
	}
	for _, mut := range []func(*Plan){func(p *Plan) { p.Config.Runtime = nil }, func(p *Plan) { p.Publication.Source.CredentialsFile = p.Publication.Backend.Path }, func(p *Plan) { p.Publication.Source.CredentialsFile = servicecredentials.PublicationCredentialsPath }, func(p *Plan) { p.Publication.Identity.ConfigSHA256 = strings.Repeat("d", 64) }} {
		bad := publicationPlanFixture(t)
		mut(&bad)
		if validatePublicationPlan(bad) == nil {
			t.Fatal("unsafe publication plan accepted")
		}
	}
}
func TestPublicationCredentialsPrivateAndNeverHashedInReceipts(t *testing.T) {
	p := publicationPlanFixture(t)
	secret := []byte(`{"access_key_id":"fixture-access","secret_access_key":"fixture-sensitive-value"}`)
	files := publicationFiles(p.Publication, secret)
	if len(files) != 2 || files[0].mode != 0600 || files[1].mode != 0600 || files[0].ticket || !files[1].ticket {
		t.Fatal("secret ownership/digest boundary changed")
	}
	generated, identity, e := publicationconfig.ParseFile(files[0].data)
	if e != nil || identity != p.Publication.Identity || generated.CredentialsFile != servicecredentials.PublicationCredentialsPath {
		t.Fatal("generated backend binding changed", e)
	}
	if !strings.Contains(p.NodeUnit, "LoadCredential=publication-backend.json:"+configRoot+"/publication-backend.json") || !strings.Contains(p.NodeUnit, "LoadCredential=publication-credentials.json:"+configRoot+"/publication-credentials.json") {
		t.Fatal("missing fixed credential unit entries")
	}
	if strings.Contains(p.HelperUnit, "publication") {
		t.Fatal("helper got storage credentials")
	}
	records := []record{{Path: files[0].path, SHA256: hash(files[0].data), Mode: 0600}, {Path: files[1].path, Mode: 0600}}
	for _, r := range records {
		if e := validateFileRecord(p, r); e != nil {
			t.Fatal(e)
		}
		if !expectedInstalledFiles(p)[r.Path] {
			t.Fatal("replay omits mandatory publication file")
		}
	}
	plan, _ := json.Marshal(p)
	done, _ := json.Marshal(completion{Version: 1, PlanDigest: p.Digest, Files: records})
	for _, b := range [][]byte{plan, done} {
		for _, private := range []string{"fixture-access", "fixture-sensitive-value", hash(secret)} {
			if strings.Contains(string(b), private) {
				t.Fatal("secret leaked to plan/receipt")
			}
		}
	}
	for _, mut := range []func(*record){func(r *record) { r.SHA256 = hash(secret) }, func(r *record) { r.Mode = 0644 }, func(r *record) { r.UID = UID }} {
		bad := records[1]
		mut(&bad)
		if validateFileRecord(p, bad) == nil {
			t.Fatal("unsafe secret receipt accepted")
		}
	}
	bad := records[0]
	bad.SHA256 = strings.Repeat("f", 64)
	if validateFileRecord(p, bad) == nil {
		t.Fatal("generated backend drift accepted")
	}
	if validateFileRecord(fixturePlan(), records[1]) == nil {
		t.Fatal("foreign publication secret adopted")
	}
}

func TestPublicationPlanRoundTripPreservesDestinationBinding(t *testing.T) {
	original := publicationPlanFixture(t)
	if !original.Publication.Identity.Enabled {
		t.Fatal("fixture must reproduce process-local enabled identity")
	}
	raw, e := json.Marshal(original)
	if e != nil {
		t.Fatal(e)
	}
	var restored Plan
	if e = decode(raw, &restored); e != nil {
		t.Fatal(e)
	}
	if restored.Publication.Identity.Enabled {
		t.Fatal("process-local enabled flag unexpectedly serialized")
	}
	if e = ValidatePlan(restored); e != nil {
		t.Fatal("serialized plan failed validation", e)
	}
	if restored.Digest != original.Digest || planHash(restored) != original.Digest {
		t.Fatal("roundtrip changed plan digest")
	}
	for _, mutate := range []func(*Plan){func(p *Plan) { p.Publication.Identity.ID = "foreign" }, func(p *Plan) { p.Publication.Identity.ConfigSHA256 = strings.Repeat("f", 64) }, func(p *Plan) { p.Publication.Identity.Scope = "independent_unqualified" }} {
		var changed Plan
		if e = decode(raw, &changed); e != nil {
			t.Fatal(e)
		}
		mutate(&changed)
		changed.Digest = planHash(changed)
		if ValidatePlan(changed) == nil {
			t.Fatal("persisted destination identity tampering accepted")
		}
	}
}
