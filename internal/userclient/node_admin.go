package userclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strconv"

	"github.com/shapehost/shapebox/internal/machines"
)

// NodePageSize is the page size the CLI requests. Each node carries at most
// 16 KiB of reported capabilities, so a page stays well inside maxDocument.
const NodePageSize = 100

// maxNodePages bounds one full inventory read (NodePageSize*maxNodePages nodes).
const maxNodePages = 2000

type nodePage struct {
	Nodes     []json.RawMessage `json:"nodes"`
	NextAfter *string           `json:"next_after,omitempty"`
}

// NodesPage reads one administrator inventory page of up to limit (1..1000) nodes
// whose IDs sort after the cursor. The response carries next_after when more
// nodes exist.
func (c *Client) NodesPage(ctx context.Context, after string, limit int) (json.RawMessage, error) {
	_, raw, e := c.nodesPage(ctx, after, limit)
	return raw, e
}

func (c *Client) nodesPage(ctx context.Context, after string, limit int) (nodePage, json.RawMessage, error) {
	var page nodePage
	if limit < 1 || limit > 1000 || after != "" && !maintenanceNodeID.MatchString(after) {
		return page, nil, errors.New("invalid node page request")
	}
	query := url.Values{"limit": {strconv.Itoa(limit)}}
	if after != "" {
		query.Set("after", after)
	}
	raw, _, e := c.request(ctx, "/v1/nodes?"+query.Encode(), "GET", nil, true)
	if e != nil {
		return page, nil, e
	}
	// Omission and an empty cursor end pagination. Explicit null cannot
	// establish that the inventory is complete.
	page.NextAfter = new(string)
	if !uniqueObjectKeys(raw, false) || json.Unmarshal(raw, &page) != nil || page.NextAfter == nil || page.Nodes == nil || len(page.Nodes) > limit {
		return nodePage{}, nil, errors.New("invalid node page response")
	}
	last := after
	for _, row := range page.Nodes {
		var node struct {
			ID string `json:"id"`
		}
		// Fold struct field names while preserving case-sensitive keys
		// inside the opaque capabilities document.
		if !uniqueObjectKeys(row, false) || json.Unmarshal(row, &node) != nil || !maintenanceNodeID.MatchString(node.ID) || node.ID <= last {
			return nodePage{}, nil, errors.New("invalid node page row")
		}
		last = node.ID
	}
	if *page.NextAfter != "" && (len(page.Nodes) == 0 || *page.NextAfter != last) {
		return nodePage{}, nil, errors.New("invalid node page cursor")
	}
	return page, raw, nil
}

// allNodes follows the keyset cursor until the inventory is exhausted and
// returns the legacy {"nodes":[...]} document. Pages are separate reads, so the
// result is not a single-instant snapshot.
func (c *Client) allNodes(ctx context.Context) (json.RawMessage, error) {
	all := []json.RawMessage{}
	after := ""
	for i := 0; i < maxNodePages; i++ {
		page, _, e := c.nodesPage(ctx, after, NodePageSize)
		if e != nil {
			return nil, e
		}
		all = append(all, page.Nodes...)
		if *page.NextAfter == "" {
			return json.Marshal(map[string]any{"nodes": all})
		}
		after = *page.NextAfter
	}
	return nil, errors.New("node inventory exceeds the client page bound; use --limit and --after")
}

// RevokeNode permanently revokes a node through the administrator API. The API
// has no un-revoke; a revoked node must enroll again with a fresh ticket.
func (c *Client) RevokeNode(ctx context.Context, node string) (json.RawMessage, error) {
	return c.RevokeNodeWithReason(ctx, node, "")
}

// RevokeNodeWithReason revokes a node and gives the audit log an optional
// reason code: compromised, decommission or other. An empty reason sends the
// same body as RevokeNode always did.
func (c *Client) RevokeNodeWithReason(ctx context.Context, node, reason string) (json.RawMessage, error) {
	return c.RevokeNodeAcceptingHoldLeak(ctx, node, reason, false)
}

// RevokeNodeAcceptingHoldLeak is RevokeNodeWithReason that can accept leaving
// the node's checkpoint holds charged (CKP-104). Without acceptHoldLeak the
// control plane refuses a revoke of a node that still holds checkpoint
// storage with checkpoint_holds_remain (an *APIError naming the count),
// unless the reason is compromised. A revoke that left holds returns the
// record the control plane wrote as "checkpoint_hold_leak".
func (c *Client) RevokeNodeAcceptingHoldLeak(ctx context.Context, node, reason string, acceptHoldLeak bool) (json.RawMessage, error) {
	if !recoveryNode.MatchString(node) {
		return nil, errors.New("invalid node ID")
	}
	switch reason {
	case "", "compromised", "decommission", "other":
	default:
		return nil, errors.New("invalid revoke reason")
	}
	input := map[string]any{}
	if reason != "" {
		input["reason"] = reason
	}
	if acceptHoldLeak {
		input["accept_checkpoint_hold_leak"] = true
	}
	body, e := json.Marshal(input)
	if e != nil {
		return nil, e
	}
	data, _, e := c.request(ctx, "/v1/nodes/"+node+"/revoke", "POST", body, true)
	if e != nil {
		return nil, e
	}
	var recorded struct {
		Leak json.RawMessage `json:"checkpoint_hold_leak"`
	}
	if json.Unmarshal(data, &recorded) != nil {
		return nil, errors.New("invalid node revoke response")
	}
	out := map[string]any{"node_id": node, "revoked": true}
	if reason != "" {
		out["reason"] = reason
	}
	if len(recorded.Leak) > 0 {
		out["checkpoint_hold_leak"] = recorded.Leak
	}
	return json.Marshal(out)
}

// CancelEnrollment cancels an unredeemed enrollment ticket. Repeating it with the
// same reason returns the original audit record with "replayed":true.
func (c *Client) CancelEnrollment(ctx context.Context, ticket, reason string) (json.RawMessage, error) {
	if !recoveryNode.MatchString(ticket) {
		return nil, errors.New("invalid enrollment ticket ID")
	}
	switch reason {
	case "issuance_reply_lost", "withdrawn", "compromised":
	default:
		return nil, errors.New("reason must be issuance_reply_lost, withdrawn or compromised")
	}
	body, _ := json.Marshal(map[string]string{"reason": reason})
	raw, _, e := c.request(ctx, "/v1/node-enrollments/"+ticket+"/cancel", "POST", body, true)
	if e != nil {
		return nil, e
	}
	var record struct {
		TicketID string `json:"ticket_id"`
		Reason   string `json:"reason"`
	}
	if json.Unmarshal(raw, &record) != nil || record.TicketID != ticket || record.Reason != reason {
		return nil, errors.New("invalid cancellation response")
	}
	return raw, nil
}

// CancelCertificateRecovery cancels an unconsumed expired-certificate recovery
// ticket of node. Repeating it with the same reason returns the original audit
// record with "replayed":true. ticket_state is "pending" or "expired".
func (c *Client) CancelCertificateRecovery(ctx context.Context, node, ticket, reason string) (json.RawMessage, error) {
	if !recoveryNode.MatchString(node) {
		return nil, errors.New("invalid node ID")
	}
	if !recoveryNode.MatchString(ticket) {
		return nil, errors.New("invalid certificate recovery ticket ID")
	}
	switch reason {
	case "issuance_reply_lost", "withdrawn", "compromised":
	default:
		return nil, errors.New("reason must be issuance_reply_lost, withdrawn or compromised")
	}
	body, _ := json.Marshal(map[string]string{"reason": reason})
	raw, _, e := c.request(ctx, "/v1/nodes/"+node+"/certificate-recoveries/"+ticket+"/cancel", "POST", body, true)
	if e != nil {
		return nil, e
	}
	var record struct {
		RecoveryID  string `json:"recovery_id"`
		NodeID      string `json:"node_id"`
		Reason      string `json:"reason"`
		TicketState string `json:"ticket_state"`
	}
	if json.Unmarshal(raw, &record) != nil || record.RecoveryID != ticket || record.NodeID != node || record.Reason != reason || (record.TicketState != "pending" && record.TicketState != "expired") {
		return nil, errors.New("invalid cancellation response")
	}
	return raw, nil
}

// NodeCARotationStatus reads the node CA rotation state (OPS-05 K2b).
func (c *Client) NodeCARotationStatus(ctx context.Context) (json.RawMessage, error) {
	data, _, e := c.request(ctx, "/v1/node-ca-rotation", "GET", nil, true)
	return data, e
}

// StageNodeCA records the loaded verify-only node CA, named by the SHA-256 of
// its certificate DER, as the successor of the active CA.
func (c *Client) StageNodeCA(ctx context.Context, verifyCASHA256 string) (json.RawMessage, error) {
	body, e := json.Marshal(map[string]string{"verify_ca_sha256": verifyCASHA256})
	if e != nil {
		return nil, e
	}
	data, _, e := c.request(ctx, "/v1/node-ca-rotation/stage", "POST", body, true)
	return data, e
}

// RetireNodeCA retires the node CA of a public CA certificate PEM.
func (c *Client) RetireNodeCA(ctx context.Context, caPEM []byte) (json.RawMessage, error) {
	body, e := json.Marshal(map[string]string{"ca_pem": string(caPEM)})
	if e != nil {
		return nil, e
	}
	data, _, e := c.request(ctx, "/v1/node-ca-rotation/retire", "POST", body, true)
	return data, e
}

// CutOverNodeCA records the cut-over from the staged rotation's source CA to
// its successor, each named by the SHA-256 of its certificate DER, with the
// node IDs the administrator accepts losing (OPS-05 K3, Q7).
func (c *Client) CutOverNodeCA(ctx context.Context, fromCASHA256, toCASHA256 string, exclude []string) (json.RawMessage, error) {
	if exclude == nil {
		exclude = []string{}
	}
	body, e := json.Marshal(map[string]any{"from_ca_sha256": fromCASHA256, "to_ca_sha256": toCASHA256, "exclude": exclude})
	if e != nil {
		return nil, e
	}
	data, _, e := c.request(ctx, "/v1/node-ca-rotation/cutover", "POST", body, true)
	return data, e
}

var publicationHolderCursor = regexp.MustCompile(`^[0-9a-f]{96}$`)

// ValidPublicationHolderCursor checks the shape of an opaque holder cursor.
func ValidPublicationHolderCursor(after string) bool {
	return publicationHolderCursor.MatchString(after)
}

// PublicationHolders lists the first page of credential holder rows (SNP-06/SNP-13
// S1), optionally of one node and optionally only the rows whose credential
// rotation is due (S5), with each node's last reported role.
func (c *Client) PublicationHolders(ctx context.Context, node string, rotationDue bool) (json.RawMessage, error) {
	return c.PublicationHoldersPage(ctx, node, rotationDue, "")
}

// PublicationHoldersPage reads a single page. Use the previous page's
// next with the same filters, or an empty string for the first page.
func (c *Client) PublicationHoldersPage(ctx context.Context, node string, rotationDue bool, after string) (json.RawMessage, error) {
	q := url.Values{}
	if after != "" {
		if !ValidPublicationHolderCursor(after) {
			return nil, errors.New("invalid publication holder cursor")
		}
		q.Set("after", after)
	}
	if node != "" {
		q.Set("node", node)
	}
	if rotationDue {
		q.Set("rotation_due", "true")
	}
	path := "/v1/publication-credential-holders"
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	data, _, e := c.request(ctx, path, "GET", nil, true)
	return data, e
}

// GrantPublicationHolder records that node holds the credential of role for
// a destination identity. A nil backend means the control plane's configured
// destination.
func (c *Client) GrantPublicationHolder(ctx context.Context, node, role string, backend *machines.PublicationBackend) (json.RawMessage, error) {
	in := map[string]any{"node_id": node, "role": role}
	if backend != nil {
		in["backend"] = backend
	}
	body, e := json.Marshal(in)
	if e != nil {
		return nil, e
	}
	data, _, e := c.request(ctx, "/v1/publication-credential-holders", "POST", body, true)
	return data, e
}

// RevokePublicationHolder withdraws one holder row by its ID.
func (c *Client) RevokePublicationHolder(ctx context.Context, holder string) (json.RawMessage, error) {
	body, e := json.Marshal(map[string]string{"holder_id": holder})
	if e != nil {
		return nil, e
	}
	data, _, e := c.request(ctx, "/v1/publication-credential-holders/revoke", "POST", body, true)
	return data, e
}

// RotatedPublicationHolder records that the bucket credential behind one
// holder row of a revoked node has been rotated (S5).
func (c *Client) RotatedPublicationHolder(ctx context.Context, holder string) (json.RawMessage, error) {
	body, e := json.Marshal(map[string]string{"holder_id": holder})
	if e != nil {
		return nil, e
	}
	data, _, e := c.request(ctx, "/v1/publication-credential-holders/rotated", "POST", body, true)
	return data, e
}
