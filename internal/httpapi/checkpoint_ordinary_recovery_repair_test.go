package httpapi

import (
	"crypto/tls"
	"crypto/x509"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOrdinaryRepairMachineBoundaryBeforeStore(t *testing.T) {
	h := &Handler{secure: true, enrollment: enrollment.NewStore(nil, nil), machines: machines.NewStore(nil)}
	for _, path := range []string{"/v1/nodes/checkpoints/ordinary-resume-recovery-repair-next", "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-prepare-authorize", "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-authorize", "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-complete"} {
		for _, mode := range []string{"anonymous", "cookie", "origin", "unknown-field"} {
			t.Run(path+mode, func(t *testing.T) {
				body := "{}"
				if mode == "unknown-field" {
					body = `{"command":"arbitrary"}`
				}
				r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
				r.Header.Set("Content-Type", "application/json")
				want := 401
				switch mode {
				case "cookie":
					r.Header.Set("Cookie", "session=irrelevant")
					want = 403
				case "origin":
					r.Header.Set("Origin", "https://example.test")
					want = 403
				case "unknown-field":
					cert := &x509.Certificate{}
					r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
					want = 400
				}
				w := httptest.NewRecorder()
				h.machineRequest(w, r)
				if w.Code != want {
					t.Fatalf("status=%d want=%d", w.Code, want)
				}
			})
		}
	}
}
