package machines

import (
	"bytes"

	"github.com/shapehost/shapebox/internal/audit"
)

// Independently retained inputs for one reserved enrollment. The caller must
// establish their association with the original locked installation, reconcile
// the consumed ticket and obtain the witness head independently of this log.
type teardownEnrollmentPin struct {
	NodeID, InstallPlanSHA256, GenerationSHA256 string
	Issuer, TicketID, CSRSHA256                 string
	TTLSeconds                                  int64
	Certificate                                 [32]byte
	ChallengeID, ReceiptSHA256                  string
}

// matchesAssignments is an offline consistency check for an unrotated node.
// Recompute the assignments against the very same chain, excluding admissions
// before the selected qualification. This does not grant export authority.
func (p teardownEnrollmentPin) matchesAssignments(head verifiedAssignmentHead, rows []audit.Row, records teardownAssignmentRecords) bool {
	qualified := p.qualificationSequence(head.Anchor, rows)
	if qualified <= 0 {
		return false
	}
	digest, err := teardownAssignmentDigestAfter(head.Anchor, rows, records, qualified)
	return err == nil && digest == head.AssignmentsSHA256
}

// The caller must also verify the entire chain against the independent tip.
func (p teardownEnrollmentPin) qualificationSequence(a teardownAssignmentAnchor, rows []audit.Row) int64 {
	if !reviewIdentity.MatchString(p.NodeID) || a.NodeID != p.NodeID || a.InstallPlanSHA256 != p.InstallPlanSHA256 ||
		a.GenerationSHA256 != p.GenerationSHA256 || !reviewIdentity.MatchString(p.Issuer) || !commandID.MatchString(p.TicketID) ||
		!commandHash.MatchString(p.CSRSHA256) || p.TTLSeconds < 60 || p.TTLSeconds > 3600 || p.Certificate == [32]byte{} ||
		!commandID.MatchString(p.ChallengeID) || !commandHash.MatchString(p.ReceiptSHA256) ||
		len(rows) > audit.MaxAssignmentRows || int64(len(rows)) != a.Seq {
		return 0
	}

	issued, redeemed := false, false
	var qualified int64
	for _, r := range rows {
		if r.Action == "enrollment.ticket.cancel" && r.TargetID == p.TicketID {
			return 0
		}
		if r.Action == "enrollment.ticket.issue" {
			var d struct {
				Node string `json:"reserved_node_id"`
				TTL  int64  `json:"ttl_seconds"`
			}
			if !decodeAssignmentObject(r.Details, &d) {
				return 0
			}
			if r.TargetID != p.TicketID && d.Node != p.NodeID {
				continue
			}
			if issued || r.TargetKind != "ticket" || r.TargetID != p.TicketID || d.Node != p.NodeID || d.TTL != p.TTLSeconds ||
				r.ActorKind != "user" || !r.PlatformAdmin || r.ActorID != p.Issuer || len(r.NodeCertFingerprint) != 0 ||
				r.Outcome != "succeeded" || r.ProjectID != "" || r.OperationID != "" || r.ReasonCode != "" {
				return 0
			}
			issued = true
			continue
		}
		nodeActor := r.ActorKind == "node" && r.ActorID == p.NodeID
		// Rotation is authenticated by the predecessor, even if the successor
		// never emits another event. A fingerprint comparison alone misses it.
		if (nodeActor || r.TargetID == p.NodeID) && (r.Action == "certificate.rotate" || r.Action == "certificate.recovery.redeem") {
			return 0
		}
		if nodeActor && (!bytes.Equal(r.NodeCertFingerprint, p.Certificate[:]) || r.PlatformAdmin || r.AuthSessionID != "" ||
			(r.Action != "enrollment.redeem" && (!redeemed || r.AuthnMethod != "node_mtls"))) {
			return 0
		}
		if r.Action != "enrollment.redeem" && r.Action != "qualification.accept" {
			continue
		}
		relevant := nodeActor || r.TargetID == p.NodeID
		if r.Action == "enrollment.redeem" {
			var d struct {
				Ticket string `json:"ticket_id"`
				CSR    string `json:"csr_sha256"`
			}
			if !decodeAssignmentObject(r.Details, &d) {
				return 0
			}
			if !relevant && d.Ticket != p.TicketID {
				continue
			}
			if !issued || redeemed || r.AuthnMethod != "ticket" || d.Ticket != p.TicketID || d.CSR != p.CSRSHA256 {
				return 0
			}
			redeemed = true
		} else {
			var d struct {
				Challenge  string `json:"challenge_id"`
				Receipt    string `json:"receipt_sha256"`
				Generation string `json:"generation_sha256"`
			}
			if !decodeAssignmentObject(r.Details, &d) {
				return 0
			}
			if !relevant && d.Challenge != p.ChallengeID && d.Receipt != p.ReceiptSHA256 {
				continue
			}
			if !redeemed || d.Generation != p.GenerationSHA256 || !commandID.MatchString(d.Challenge) || !commandHash.MatchString(d.Receipt) {
				return 0
			}
			if d.Challenge == p.ChallengeID {
				if qualified != 0 || d.Receipt != p.ReceiptSHA256 {
					return 0
				}
				qualified = r.Seq
			} else if d.Receipt == p.ReceiptSHA256 {
				return 0
			}
		}
		if !nodeActor || r.TargetKind != "node" || r.TargetID != p.NodeID || r.Outcome != "succeeded" || r.ProjectID != "" || r.OperationID != "" || r.ReasonCode != "" {
			return 0
		}
	}
	return qualified
}
