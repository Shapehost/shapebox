package snapshotstore

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const (
	versioningEnabled   = `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`
	versioningSuspended = `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Suspended</Status></VersioningConfiguration>`
	versioningNever     = `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>`
	lockGovernance      = `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>`
	lockComplianceYears = `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Years>1</Years></DefaultRetention></Rule></ObjectLockConfiguration>`
	lockNoRule          = `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`
	lockZeroPeriod      = `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>0</Days></DefaultRetention></Rule></ObjectLockConfiguration>`
	lockNoMode          = `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>`
	lockDisabledRule    = `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>`
)

// reply is one canned bucket-configuration answer: an XML body, or an S3
// error code with its status.
type reply struct {
	status int
	body   string
}

type protectionFixture struct {
	mu       sync.Mutex
	requests []string
}

func newProtectionFixture(t *testing.T, versioning, lock reply) (*Store, *protectionFixture) {
	t.Helper()
	f := &protectionFixture{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests = append(f.requests, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
		f.mu.Unlock()
		var answer reply
		switch {
		case r.Method != "GET" || strings.Trim(r.URL.Path, "/") != "snapshot-test":
			errorXML(w, 405, "MethodNotAllowed")
			return
		case r.URL.Query().Has("versioning"):
			answer = versioning
		case r.URL.Query().Has("object-lock"):
			answer = lock
		default:
			errorXML(w, 400, "InvalidRequest")
			return
		}
		if answer.status != 200 {
			errorXML(w, answer.status, answer.body)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		w.Header().Set("Content-Length", fmt.Sprint(len(answer.body)))
		w.Write([]byte(answer.body))
	}))
	t.Cleanup(server.Close)
	s, err := New(config(server.URL), credentials())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, f
}

func ok(body string) reply { return reply{200, body} }

func TestBucketProtectionReportsProviderConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name             string
		versioning, lock reply
		want             BucketProtection
	}{
		{"versioned_governance", ok(versioningEnabled), ok(lockGovernance), BucketProtection{Versioning: ProtectionEnabled, ObjectLock: ProtectionEnabled, ObjectLockMode: "GOVERNANCE"}},
		{"versioned_compliance_years", ok(versioningEnabled), ok(lockComplianceYears), BucketProtection{Versioning: ProtectionEnabled, ObjectLock: ProtectionEnabled, ObjectLockMode: "COMPLIANCE"}},
		{"suspended_no_lock", ok(versioningSuspended), reply{404, "ObjectLockConfigurationNotFoundError"}, BucketProtection{Versioning: ProtectionNotEnabled, ObjectLock: ProtectionNotEnabled}},
		{"never_versioned", ok(versioningNever), reply{404, "ObjectLockConfigurationNotFoundError"}, BucketProtection{Versioning: ProtectionNotEnabled, ObjectLock: ProtectionNotEnabled}},
		{"lock_without_default_rule", ok(versioningEnabled), ok(lockNoRule), BucketProtection{Versioning: ProtectionEnabled, ObjectLock: ProtectionNotEnabled}},
		{"lock_zero_period", ok(versioningEnabled), ok(lockZeroPeriod), BucketProtection{Versioning: ProtectionEnabled, ObjectLock: ProtectionNotEnabled}},
		{"lock_without_mode", ok(versioningEnabled), ok(lockNoMode), BucketProtection{Versioning: ProtectionEnabled, ObjectLock: ProtectionNotEnabled}},
		{"rule_without_lock_enabled", ok(versioningEnabled), ok(lockDisabledRule), BucketProtection{Versioning: ProtectionEnabled, ObjectLock: ProtectionNotEnabled}},
		{"access_denied", reply{403, "AccessDenied"}, reply{403, "AccessDenied"}, BucketProtection{Versioning: ProtectionUnknown, ObjectLock: ProtectionUnknown}},
		{"missing_bucket", reply{404, "NoSuchBucket"}, reply{404, "NoSuchBucket"}, BucketProtection{Versioning: ProtectionUnknown, ObjectLock: ProtectionUnknown}},
		{"not_implemented", reply{501, "NotImplemented"}, reply{501, "NotImplemented"}, BucketProtection{Versioning: ProtectionUnknown, ObjectLock: ProtectionUnknown}},
		{"versioning_unreadable_lock_present", reply{503, "SlowDown"}, ok(lockGovernance), BucketProtection{Versioning: ProtectionUnknown, ObjectLock: ProtectionEnabled, ObjectLockMode: "GOVERNANCE"}},
		{"oversized_answer_bounded", ok(versioningEnabled[:len(versioningEnabled)-len("</VersioningConfiguration>")] + strings.Repeat(" ", int(maxControlResponseBytes)) + "</VersioningConfiguration>"), ok(lockGovernance), BucketProtection{Versioning: ProtectionUnknown, ObjectLock: ProtectionEnabled, ObjectLockMode: "GOVERNANCE"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, f := newProtectionFixture(t, tc.versioning, tc.lock)
			got, err := s.BucketProtection(context.Background())
			if err != nil || got != tc.want {
				t.Fatalf("got %+v, %v; want %+v", got, err, tc.want)
			}
			if got.VersioningEnabled() != (tc.want.Versioning == ProtectionEnabled) {
				t.Fatal("VersioningEnabled disagrees with Versioning")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			// Exactly two bucket-configuration reads; no object, listing or
			// configuration-changing request.
			if len(f.requests) != 2 || !strings.Contains(f.requests[0], "versioning") || !strings.Contains(f.requests[1], "object-lock") {
				t.Fatal("unexpected requests", f.requests)
			}
		})
	}
}

func TestBucketProtectionRefusesUnusableStoreAndCanceledContext(t *testing.T) {
	var nilStore *Store
	if _, err := nilStore.BucketProtection(context.Background()); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	s, f := newProtectionFixture(t, ok(versioningEnabled), ok(lockGovernance))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := s.BucketProtection(ctx)
	if !errors.Is(err, context.Canceled) || got.VersioningEnabled() {
		t.Fatal("canceled check", got, err)
	}
	if _, err = (&Store{api: &fakeAPI{}, bucket: "snapshot-test"}).BucketProtection(context.Background()); !errors.Is(err, ErrInvalid) {
		t.Fatal("adapter without bucket-configuration calls", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) != 0 {
		t.Fatal("refused check reached the provider", f.requests)
	}
}

// A provider may report Enabled while excluding publication keys from
// versioning. Exercise the wire response through the actual SDK adapter.
func TestBucketProtectionRequiresUnambiguousVersioning(t *testing.T) {
	const enabled = "<Status>Enabled</Status>"
	for _, tc := range []struct {
		name, body, want string
	}{
		{"plain", enabled, ProtectionEnabled},
		{"mfa first", "<MfaDelete>Disabled</MfaDelete>" + enabled, ProtectionEnabled},
		{"duplicate_mfa", enabled + "<MfaDelete>Disabled</MfaDelete><MFADelete>Enabled</MFADelete>", ProtectionUnknown},
		{"status_override", `<Status prefix="partial">Enabled</Status>`, ProtectionUnknown},
		{"empty_status", "<Status/>", ProtectionUnknown},
		{"split_status", "<Status>Enabled<!-- incomplete -->Suspended</Status>", ProtectionUnknown},
		{"mfa", enabled + "<MfaDelete>Disabled</MfaDelete>", ProtectionEnabled},
		{"excluded_prefix", enabled + "<ExcludedPrefixes><Prefix>lab/snapshots/</Prefix></ExcludedPrefixes>", ProtectionUnknown},
		{"purge_on_delete", enabled + "<PurgeOnDelete>Enabled</PurgeOnDelete>", ProtectionUnknown},
		{"unknown_extension", enabled + "<ProviderOverrides/>", ProtectionUnknown},
		{"conflicting_status", "<Status>Suspended</Status>" + enabled, ProtectionUnknown},
		{"conflicting_case", enabled + "<status>Enabled</status>", ProtectionUnknown},
		{"foreign_status", `<Status xmlns="urn:other">Enabled</Status>`, ProtectionUnknown},
		{"multiple_documents", enabled + "</VersioningConfiguration><VersioningConfiguration>" + enabled, ProtectionUnknown},
		{"nested", "<Status>Enabled<Override/></Status>", ProtectionUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `<?xml version="1.0"?><VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` + tc.body + "</VersioningConfiguration>"
			s, _ := newProtectionFixture(t, ok(raw), ok(lockGovernance))
			got, err := s.BucketProtection(t.Context())
			if err != nil || got.Versioning != tc.want || got.VersioningEnabled() != (tc.want == ProtectionEnabled) || got.ObjectLock != ProtectionEnabled {
				t.Fatalf("got %+v, %v; want versioning %s and independent lock check", got, err, tc.want)
			}
		})
	}
}

func TestBucketProtectionRefusesAmbiguousObjectLock(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"overflow", "<Days>30", "<Days>2147483648"},
		{"negative", "<Days>30", "<Days>-2"},
		{"nested scalar", "<Days>30", "<Days><Count>30</Count>"},
		{"duplicate mode", "<Mode>", "<Mode>COMPLIANCE</Mode><Mode>"},
		{"duplicate days", "<Days>", "<Days>0</Days><Days>"},
		{"both periods", "<Days>", "<Years>1</Years><Days>"},
		{"duplicate state", "<ObjectLockEnabled>", "<ObjectLockEnabled>Disabled</ObjectLockEnabled><ObjectLockEnabled>"},
		{"selective default", "<Rule>", "<Rule><Filter><Prefix>other/</Prefix></Filter>"},
		{"rule attribute", "<Rule>", `<Rule prefix="other/">`},
		{"foreign rule", "<Rule>", `<Rule xmlns="urn:other">`},
		{"extra rule", "<Rule>", "<Rule/><Rule>"},
		{"second document", "", "<ObjectLockConfiguration/>"},
		{"split mode", "GOVERNANCE", "GOVERN<!-- split -->ANCE"},
		{"unknown extension", "</DefaultRetention>", "<ExceptPrefix>snapshots/</ExceptPrefix></DefaultRetention>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(lockGovernance, tc.from, tc.to, 1)
			s, _ := newProtectionFixture(t, ok(versioningEnabled), ok(raw))
			got, err := s.BucketProtection(t.Context())
			if err != nil || got.Versioning != ProtectionEnabled || got.ObjectLock != ProtectionUnknown || got.ObjectLockMode != "" {
				t.Fatalf("ambiguous response reported %+v %v", got, err)
			}
		})
	}
}
