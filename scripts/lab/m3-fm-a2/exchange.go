//go:build integration && (darwin || linux)

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"time"

	"github.com/shapehost/shapebox/internal/a2lab"
	"github.com/shapehost/shapebox/internal/auth"
)

// The private browser channel carries only this preselected scope, fresh
// challenges, a public removal receipt and the redacted observation.
type request struct {
	Origin       string `json:"origin"`
	Project      string `json:"project_id"`
	Machine      string `json:"machine_id"`
	Generation   int64  `json:"generation"`
	User         string `json:"user_id"`
	Surface      string `json:"surface"`
	Receipt      string `json:"receipt_id"`
	ClockErrorMS int64  `json:"clock_error_ms"`
}

func (r request) role() string {
	switch r.Surface {
	case "terminal":
		return "operator"
	case "desktop":
		return "viewer"
	}
	return ""
}

type evidence struct {
	Version    int    `json:"version"`
	Surface    string `json:"surface"`
	Mode       string `json:"mode"`
	Digest     string `json:"correlation_sha256"`
	Started    string `json:"started_at"`
	ReceiptAt  string `json:"receipt_at"`
	Clock      int64  `json:"clock_error_ms"`
	Elapsed    int64  `json:"invocation_to_close_ms"`
	Difference int64  `json:"receipt_to_close_ms"`
	Code       int    `json:"close_code"`
	Reason     string `json:"reason"`
	Ticket     int    `json:"ticket_status"`
	SameLogin  bool   `json:"same_login"`
}

const milliseconds = "2006-01-02T15:04:05.000Z"

// Use the same field order and ASCII scope as the browser's JSON.stringify.
func (r request) correlation(id string) string {
	scope := struct {
		Origin     string `json:"origin"`
		Project    string `json:"project_id"`
		Machine    string `json:"machine_id"`
		Generation int64  `json:"generation"`
		User       string `json:"user_id"`
		Surface    string `json:"surface"`
		Role       string `json:"role"`
	}{r.Origin, r.Project, r.Machine, r.Generation, r.User, r.Surface, r.role()}
	raw, _ := json.Marshal([]any{"A2", scope, r.Receipt, id})
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

func (e evidence) valid(r request, removed auth.ProvisionReceipt, ready, invoked, now int64) bool {
	started, err := time.Parse(milliseconds, e.Started)
	mode := "control"
	if r.Surface == "desktop" {
		mode = "view"
	}
	if err != nil || started.Format(milliseconds) != e.Started || e.Version != 1 || e.Surface != r.Surface ||
		e.Mode != mode || e.Digest != r.correlation(removed.ID) || e.Clock != r.ClockErrorMS ||
		e.ReceiptAt != removed.CreatedAt.UTC().Format(milliseconds) || e.Elapsed < 0 || e.Elapsed > 10000 ||
		e.Code != 4401 || e.Reason != "unauthorized" || e.Ticket != 403 || !e.SameLogin {
		return false
	}
	closed := started.UnixMilli() + e.Elapsed
	return ready <= started.UnixMilli() && started.UnixMilli() <= invoked && invoked <= closed && closed <= now &&
		e.Difference == closed-removed.CreatedAt.UnixMilli() && e.Difference >= -r.ClockErrorMS
}

type outcome struct {
	Plan        string                 `json:"plan_sha256"`
	Attempt     bool                   `json:"removal_started"`
	Removal     *auth.ProvisionReceipt `json:"confirmed_removal,omitempty"`
	Restoration *auth.ProvisionReceipt `json:"confirmed_restoration,omitempty"`
	Observation *evidence              `json:"observation,omitempty"`
	Verified    bool                   `json:"verified"`
}

// Reject missing, duplicated, reordered or extra fields. A complete line
// must match the one encoding this specific producer emits.
func receive(reader *bufio.Reader, dst any) bool {
	line, err := reader.ReadSlice('\n')
	if err != nil || json.Unmarshal(line, dst) != nil {
		return false
	}
	canonical, err := json.Marshal(dst)
	return err == nil && bytes.Equal(line[:len(line)-1], canonical)
}

type stage struct {
	Name      string `json:"stage"`
	Challenge string `json:"challenge"`
}

func challenge(exclude string) string {
	for {
		var data [16]byte
		rand.Read(data[:])
		if v := hex.EncodeToString(data[:]); data != [16]byte{} && v != exclude {
			return v
		}
	}
}

// Only the pinned administrator CLI can choose whom to remove and restore.
// The caller owns an exclusive, fresh peer socket and a preclaimed request.
// A disconnected browser or canceled run still gets bounded reconciliation.
func (p plan) exchange(ctx context.Context, conn net.Conn, cli a2lab.Command, result *outcome) bool {
	if ctx.Err() != nil || !p.actor(ctx, cli) {
		return false
	}
	deadline, ok := ctx.Deadline()
	if !ok || conn.SetDeadline(deadline) != nil {
		return false
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	reader := bufio.NewReaderSize(conn, 4096)
	send := json.NewEncoder(conn)
	r := p.Request
	ready := time.Now().UnixMilli()
	first := challenge("")
	if send.Encode(struct {
		Stage     string  `json:"stage"`
		Request   request `json:"request"`
		Challenge string  `json:"challenge"`
	}{"ready", r, first}) != nil {
		return false
	}
	var arm stage
	if !receive(reader, &arm) || arm != (stage{"remove", first}) || ctx.Err() != nil || !p.actor(ctx, cli) {
		return false
	}
	cycle := a2lab.New(a2lab.Target{
		Project: r.Project, User: r.User, Role: r.role(), RemoveName: p.RemoveName, RestoreName: p.RestoreName,
	}, cli)
	attemptedCleanup := false
	cleanup := func() bool {
		if attemptedCleanup || !cycle.Removed() {
			return false
		}
		attemptedCleanup = true
		removal, _ := cycle.Receipts()
		result.Removal = &removal
		recovery, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		if !p.actor(recovery, cli) {
			return false
		}
		ack := cycle.Restore(recovery)
		if !cycle.Restored() {
			return false
		}
		_, restored := cycle.Receipts()
		result.Restoration = &restored
		return ack && p.actor(recovery, cli)
	}
	defer cleanup()
	result.Attempt = true
	removed, invoked, ok := cycle.Remove(ctx, r.ClockErrorMS)
	if !ok || send.Encode(struct {
		Stage   string                `json:"stage"`
		Receipt auth.ProvisionReceipt `json:"receipt"`
	}{"removed", removed}) != nil {
		return false
	}
	var report struct {
		Stage    string   `json:"stage"`
		Evidence evidence `json:"evidence"`
	}
	if !receive(reader, &report) || report.Stage != "observed" ||
		!report.Evidence.valid(r, removed, ready, invoked, time.Now().UnixMilli()) {
		return false
	}
	result.Observation = &report.Evidence
	if !cleanup() || ctx.Err() != nil {
		return false
	}
	next := challenge(first)
	if send.Encode(stage{"restored", next}) != nil {
		return false
	}
	var final stage
	return receive(reader, &final) && final == (stage{"verified", next}) && ctx.Err() == nil
}
