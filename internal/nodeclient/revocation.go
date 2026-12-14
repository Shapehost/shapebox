package nodeclient

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

// ErrNodeRevoked means the control plane revoked this node. It is returned
// only for a verified answer (verifiedRevocation) and, after that, for the
// durable marker it leaves (revocationFile). It is never Retryable: a revoked
// node stops and stays stopped until an operator tears the host down and
// re-enrolls it with a new ticket and a new identity. There is no un-revoke.
var ErrNodeRevoked = errors.New("node revoked by control plane")

// RevokedExitStatus is node-agent's exit status after a verified revocation,
// and at every later start while the marker is present. The service units list
// it in SuccessExitStatus and RestartPreventExitStatus, so systemd leaves the
// unit inactive instead of restarting it into the start limit. It is distinct
// from 1 (every other failure) and 2 (Go runtime panics).
const RevokedExitStatus = 77

// RevokedMessage is the one line node-agent logs before exiting with
// RevokedExitStatus.
const RevokedMessage = "node revoked by control plane; stopping"

// revocationFile is the durable revocation marker in the node state
// directory. Open refuses to start a client while it is present, so a
// restarted agent neither heartbeats nor enrolls again. Only removing the
// whole state directory (teardown) clears it.
const revocationFile = "revoked.json"

// revocationCode is the control plane's typed refusal body for a certificate
// of a revoked node (httpapi nodeError).
const revocationCode = "node_revoked"

type revocationMarker struct {
	Version int    `json:"version"`
	NodeID  string `json:"node_id"`
	// CertificateSHA256 is the DER SHA-256 of the client certificate the
	// refused request presented.
	CertificateSHA256 string    `json:"certificate_sha256"`
	Path              string    `json:"path"`
	ObservedAt        time.Time `json:"observed_at"`
}

// verifiedRevocation reports whether response is the control plane's typed
// revocation of node. Every condition is required:
//
//   - the request presented this node's client certificate (identity), so the
//     control plane could only have named the node after matching that
//     certificate to it;
//   - the response arrived over a completed TLS 1.3 connection whose server
//     chain verified against the pinned server CA (httpClient's RootCAs). A
//     network attacker without the control plane's server key cannot produce
//     it; a transport failure is a RequestError, never a revocation;
//   - status 403 and exactly {"error":"node_revoked","node_id":node}, with no
//     other fields, where node is this client's installed identity.
//
// Anything else (401, 5xx, a plain 403 "unauthorized", another node's ID,
// extra fields) keeps the ordinary RequestError path.
func verifiedRevocation(response *http.Response, body []byte, identity bool, node string) bool {
	if !identity || response == nil || response.StatusCode != http.StatusForbidden || !validNodeID(node) {
		return false
	}
	state := response.TLS
	if state == nil || !state.HandshakeComplete || state.Version != tls.VersionTLS13 || len(state.VerifiedChains) == 0 {
		return false
	}
	var answer struct {
		Error  string `json:"error"`
		NodeID string `json:"node_id"`
	}
	// A permanent stop requires unambiguous fields. v2 rejects duplicate
	// names and matches struct fields case-sensitively by default.
	if jsonv2.Unmarshal(body, &answer, jsonv2.RejectUnknownMembers(true)) != nil {
		return false
	}
	return answer.Error == revocationCode && answer.NodeID == node
}

func validNodeID(id string) bool {
	b, e := hex.DecodeString(id)
	return e == nil && len(b) == 16 && hex.EncodeToString(b) == id
}

// recordRevocation stops every later identity-bearing request of this client
// (httpClient) and persists the marker. It returns ErrNodeRevoked, joined with
// the persistence failure if the marker could not be written: the agent stops
// either way, and a restart then learns the revocation from the control plane
// again. Callers must not hold mu.
func (c *Client) recordRevocation(node string, certPEM []byte, path string) error {
	sum, _ := fingerprint(certPEM)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.revoked = true
	if c.lock == nil || c.state.NodeID != node {
		return ErrNodeRevoked
	}
	marker := revocationMarker{Version: 1, NodeID: node, CertificateSHA256: sum, Path: path, ObservedAt: time.Now().UTC()}
	if e := writeRevocationMarker(c.cfg.StateDirectory, marker); e != nil {
		return errors.Join(ErrNodeRevoked, fmt.Errorf("revocation marker not persisted: %w", e))
	}
	return ErrNodeRevoked
}

// writeRevocationMarker installs the marker atomically: a crash leaves either
// no marker or a complete one. An existing marker for the same node is kept.
// The marker is read and written below the pinned state directory (SEC-90
// slice 3).
func writeRevocationMarker(dir string, marker revocationMarker) error {
	root, e := pinStateRoot(dir)
	if e != nil {
		return e
	}
	defer root.Close()
	if existing, e := readRevocationMarkerAt(root); e == nil && existing != nil && existing.NodeID == marker.NodeID {
		return nil
	}
	data, e := json.Marshal(marker)
	if e != nil {
		return e
	}
	return replaceStateRecordAt(root, ".revoked-*", revocationFile, data, nil)
}

// readRevocationMarker returns nil without error when no marker exists. A
// marker that exists but is unreadable or malformed is an error, never
// "absent", and so is a state directory that exists but cannot be pinned.
func readRevocationMarker(dir string) (*revocationMarker, error) {
	root, e := pinStateRoot(dir)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, fmt.Errorf("unreadable revocation marker: %w", e)
	}
	defer root.Close()
	return readRevocationMarkerAt(root)
}

// readRevocationMarkerAt is readRevocationMarker below the pinned state
// directory.
func readRevocationMarkerAt(root *os.File) (*revocationMarker, error) {
	data, e := readStateSecretAt(root, revocationFile)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, errors.New("unreadable revocation marker")
	}
	var m revocationMarker
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&m) != nil || d.Decode(&struct{}{}) != io.EOF || m.Version != 1 || !validNodeID(m.NodeID) {
		return nil, errors.New("invalid revocation marker")
	}
	return &m, nil
}

// checkRevocationMarkerAt refuses to open a client on a revoked host. A
// marker for another identity (the identity file was removed but the marker
// kept) refuses too: only a complete teardown of the state directory
// re-enables enrollment. Called from openClient with the state loaded, below
// the state directory it pinned.
func (c *Client) checkRevocationMarkerAt(root *os.File) error {
	m, e := readRevocationMarkerAt(root)
	if e != nil || m == nil {
		return e
	}
	if m.NodeID != c.state.NodeID {
		return errors.Join(ErrNodeRevoked, errors.New("revocation marker names node "+m.NodeID+", not the installed identity; tear the host down and remove the whole state directory before re-enrollment"))
	}
	return ErrNodeRevoked
}

// Revoked reports whether this client observed a verified revocation.
func (c *Client) Revoked() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.revoked
}
