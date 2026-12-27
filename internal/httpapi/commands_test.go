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

func TestCommandMachineBoundaryBeforeStore(t *testing.T) {
	h := &Handler{secure: true, enrollment: enrollment.NewStore(nil, nil), machines: machines.NewStore(nil)}
	for _, path := range []string{"/v1/nodes/commands/lifecycle-priority", "/v1/nodes/exec/retirement-next", "/v1/nodes/exec/retirement-authorize", "/v1/nodes/exec/retirement-complete", "/v1/nodes/exec/retirement-ack", "/v1/nodes/checkpoints/cold-launch-recovery-authorize", "/v1/nodes/checkpoints/cold-launch-recovery-complete", "/v1/nodes/checkpoints/cold-disposal-authorize", "/v1/nodes/checkpoints/cold-disposal-complete", "/v1/nodes/checkpoints/cold-next", "/v1/nodes/checkpoints/cold-authorize", "/v1/nodes/checkpoints/cold-complete", "/v1/nodes/checkpoints/refusal-probe", "/v1/nodes/checkpoints/refusal-observed", "/v1/nodes/checkpoints/resume-failure", "/v1/nodes/checkpoints/suspend-failure", "/v1/nodes/checkpoints/suspend-recovery-probe", "/v1/nodes/checkpoints/suspend-recovery-observed", "/v1/nodes/checkpoints/suspend-residue-next", "/v1/nodes/checkpoints/suspend-residue-authorize", "/v1/nodes/checkpoints/suspend-residue-complete", "/v1/nodes/checkpoints/damage-probe", "/v1/nodes/checkpoints/damage-observed", "/v1/nodes/checkpoints/damage-startup-receipt", "/v1/nodes/checkpoints/damage-startup", "/v1/nodes/checkpoints/damage-startup-next", "/v1/nodes/checkpoints/damage-recovery-next", "/v1/nodes/checkpoints/damage-recovery-authorize", "/v1/nodes/checkpoints/abort-authorize", "/v1/nodes/checkpoints/abort-complete", "/v1/nodes/checkpoints/recovery-probe", "/v1/nodes/checkpoints/recovery-observed", "/v1/nodes/checkpoints/cleanup-authorize", "/v1/nodes/checkpoints/cleanup-complete", "/v1/nodes/checkpoints/next", "/v1/nodes/checkpoints/discovery-authorize", "/v1/nodes/checkpoints/discovery-complete", "/v1/nodes/checkpoints/suspend-authorize", "/v1/nodes/checkpoints/suspend-complete", "/v1/nodes/checkpoints/resume-authorize", "/v1/nodes/checkpoints/resume-complete", "/v1/nodes/publication-restores/abort-get", "/v1/nodes/publication-restores/abort-drain", "/v1/nodes/publication-restores/abort-authorize", "/v1/nodes/publication-restores/abort-complete", "/v1/nodes/publication-restores/authorize", "/v1/nodes/publication-restores/failure", "/v1/nodes/publications/cancellation-next", "/v1/nodes/publications/cancellation-get", "/v1/nodes/publications/drained", "/v1/nodes/publications/cancellation-released", "/v1/nodes/publications/cancellation-refused", "/v1/nodes/publications/journal-retire", "/v1/nodes/publications/collection-next", "/v1/nodes/publications/collection-page", "/v1/nodes/publications/collection-progress", "/v1/nodes/publications/collection-complete", "/v1/nodes/files/next", "/v1/nodes/files/authorize", "/v1/nodes/files/complete", "/v1/nodes/exec/next", "/v1/nodes/exec/authorize", "/v1/nodes/exec/complete", "/v1/nodes/commands/desired", "/v1/nodes/commands/authorize-stop", "/v1/nodes/commands/stopped", "/v1/nodes/commands/observe", "/v1/nodes/commands/next", "/v1/nodes/commands/ack"} {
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
