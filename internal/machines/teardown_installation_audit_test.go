package machines

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/audit"
)

func checkEnrollmentHistory(t *testing.T, history []audit.Row, records teardownAssignmentRecords, digest string, seal func([]audit.Row) teardownAssignmentAnchor) {
	for _, tc := range []string{
		"original", "renewal", "unrelated qualification", "conflicting receipt owner", "same plan other ticket", "same plan other CSR", "other issuer",
		"other generation", "different receipt", "missing issue", "cancelled", "second redemption", "changed certificate",
		"admission before qualification", "duplicate challenge", "wrong node", "wrong authentication", "other assignments",
		"changed chain", "reordered", "ambiguous CSR", "wrong ticket duration", "final rotation", "recovery", "unrelated rotation",
	} {
		t.Run(tc, func(t *testing.T) {
			body := slices.Clone(history)
			scope := seal(body)
			p := teardownEnrollmentPin{NodeID: scope.NodeID, GenerationSHA256: scope.GenerationSHA256, InstallPlanSHA256: scope.InstallPlanSHA256,
				Issuer: "issuer", TicketID: strings.Repeat("1", 32), CSRSHA256: strings.Repeat("2", 64), TTLSeconds: 120, Certificate: [32]byte{3}, ChallengeID: strings.Repeat("4", 32), ReceiptSHA256: strings.Repeat("5", 64)}
			for i := range body {
				if body[i].ActorKind == "node" {
					body[i].NodeCertFingerprint = p.Certificate[:]
				}
			}
			issue := audit.Row{ActorKind: "user", ActorID: p.Issuer, PlatformAdmin: true, TargetKind: "ticket", TargetID: p.TicketID, Outcome: "succeeded", Action: "enrollment.ticket.issue", AuthnMethod: "session", Details: []byte(`{"reserved_node_id":"node","ttl_seconds":120}`)}
			redeem := audit.Row{ActorKind: "node", ActorID: p.NodeID, TargetKind: "node", TargetID: p.NodeID, Outcome: "succeeded", Action: "enrollment.redeem", AuthnMethod: "ticket", NodeCertFingerprint: p.Certificate[:], Details: fmt.Appendf(nil, `{"ticket_id":"%s","csr_sha256":"%s"}`, p.TicketID, p.CSRSHA256)}
			accept := redeem
			accept.Action, accept.AuthnMethod = "qualification.accept", "node_mtls"
			accept.Details = fmt.Appendf(nil, `{"challenge_id":"%s","receipt_sha256":"%s","generation_sha256":"%s"}`, p.ChallengeID, p.ReceiptSHA256, p.GenerationSHA256)
			rows := append([]audit.Row{issue, redeem, accept}, body...)
			switch tc {
			case "final rotation", "unrelated rotation", "recovery":
				event := accept
				event.Action = "certificate.rotate"
				event.Details = fmt.Appendf(nil, `{"fingerprint":"%s","csr_sha256":"%s","issuer_sha256":"%s"}`, strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64))
				if tc == "unrelated rotation" {
					event.ActorID, event.TargetID, event.NodeCertFingerprint = "other", "other", make([]byte, 32)
				}
				if tc == "recovery" {
					event.Action, event.AuthnMethod, event.NodeCertFingerprint = "certificate.recovery.redeem", "ticket", make([]byte, 32)
					event.Details = fmt.Appendf(nil, `{"recovery_id":"%s","prior_fingerprint":"%x","fingerprint":"%x","csr_sha256":"%s","issuer_sha256":"%s"}`, strings.Repeat("a", 32), p.Certificate, event.NodeCertFingerprint, strings.Repeat("b", 64), strings.Repeat("c", 64))
				}
				rows = append(rows, event)
			case "unrelated qualification", "conflicting receipt owner":
				other := accept
				other.ActorID, other.TargetID, other.NodeCertFingerprint = "other", "other", make([]byte, 32)
				receipt := strings.Repeat("b", 64)
				if tc == "conflicting receipt owner" {
					receipt = p.ReceiptSHA256
				}
				other.Details = fmt.Appendf(nil, `{"challenge_id":"%s","receipt_sha256":"%s","generation_sha256":"%s"}`, strings.Repeat("a", 32), receipt, p.GenerationSHA256)
				rows = append(rows, other)
			case "renewal":
				other := accept
				other.Details = fmt.Appendf(nil, `{"challenge_id":"%s","receipt_sha256":"%s","generation_sha256":"%s"}`, strings.Repeat("a", 32), strings.Repeat("b", 64), p.GenerationSHA256)
				rows = append(rows, other)
			case "same plan other ticket":
				p.TicketID = strings.Repeat("9", 32)
			case "same plan other CSR":
				p.CSRSHA256 = strings.Repeat("9", 64)
			case "other issuer":
				p.Issuer = "other"
			case "other generation":
				p.GenerationSHA256 = strings.Repeat("9", 64)
			case "different receipt":
				p.ReceiptSHA256 = strings.Repeat("9", 64)
			case "missing issue":
				rows = rows[1:]
			case "cancelled":
				issue.Action = "enrollment.ticket.cancel"
				issue.Details = []byte("{}")
				rows = append(rows, issue)
			case "second redemption":
				rows = append(rows, redeem)
			case "changed certificate":
				rows[5].NodeCertFingerprint = make([]byte, 32)
			case "admission before qualification":
				rows[2], rows[3] = rows[3], rows[2]
			case "duplicate challenge":
				rows = append(rows, accept)
			case "wrong node":
				rows[1].TargetID = "other"
			case "wrong authentication":
				rows[2].AuthnMethod = "ticket"
			case "reordered":
				rows[0], rows[1] = rows[1], rows[0]
			case "ambiguous CSR":
				rows[1].Details = append([]byte(`{"CSR_SHA256":"conflict",`), redeem.Details[1:]...)
			case "wrong ticket duration":
				p.TTLSeconds++
			}
			for i := range rows {
				canonical, err := audit.CanonicalJSON(rows[i].Details)
				if err != nil {
					t.Fatal(err)
				}
				rows[i].Details = canonical
			}
			head := verifiedAssignmentHead{Anchor: seal(rows), AssignmentsSHA256: digest}
			if baseline, err := teardownAssignmentDigest(head.Anchor, rows, records); err != nil || baseline != digest {
				t.Fatal("invalid baseline", err)
			}
			if tc == "other assignments" {
				head.AssignmentsSHA256 = strings.Repeat("9", 64)
			}
			if tc == "changed chain" {
				rows[0].RequestID = "unexpected"
			}
			if got := p.matchesAssignments(head, rows, records); got != (tc == "original" || tc == "unrelated qualification" || tc == "renewal" || tc == "unrelated rotation") {
				t.Fatalf("matched = %v", got)
			}
		})
	}
}
