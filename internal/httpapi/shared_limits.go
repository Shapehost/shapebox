package httpapi

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/ratelimit"
	"github.com/shapehost/shapebox/internal/sharedlimit"
)

// Shared budgets (M7-03 cross-process limits, migration 0065).
//
// The in-process limiters (request_limits.go, throttle.go) are per process: N
// control-plane processes behind a load balancer each grant the full budget,
// and a restart refills it. The budgets that bound abuse rather than
// per-process capacity are therefore charged a second time in PostgreSQL,
// after the in-process tier admitted the request, so a flood the in-process
// tier refuses never reaches the database:
//
//   - login_address, login_account: password login and bootstrap (address,
//     then submitted account), password change (address, then user), OIDC
//     start and callback (address). Same rates as the in-process login
//     throttle. Fail closed: when the database cannot answer the request is
//     refused with 503 (the route needs the database anyway).
//   - redeem_address: node enrollment and certificate-recovery redeem. Fail
//     closed.
//   - ticket_issue (per user): enrollment, certificate-recovery, preview,
//     desktop, terminal and file-transfer ticket issuance. Fail closed.
//   - project_mutation (per user): machine create, start, wake, suspend,
//     resume, snapshot create and restore, publication create and restore.
//     Fail open: these routes are already authenticated and charged to the
//     in-process user bucket, so a failing limiter table must not stop
//     interactive work that the rest of the database can still serve.
//
// The global ceilings (login global, redeem global, anonymous/authenticated
// global, login page global) and every per-request bucket stay per process:
// they protect per-process capacity (Argon2 slots, handler goroutines, the
// process's own pool) and must never cost a database round trip per request.
// The login page class (login_page_limits.go) is never charged here and stays
// database-free.
//
// Refusals of the credential classes use the login throttle's response (429
// try_later), identical for existing and unknown accounts. Refusals of the
// user classes are 429 {"error":"rate_limited","scope":"user"} with
// Retry-After.
var (
	sharedLoginAddress = sharedlimit.Class{ID: 1, Name: "login_address", Rate: ratelimit.Rate{Burst: loginClient.burst, PerSecond: loginClient.rate}, Slots: 1 << 16}
	sharedLoginAccount = sharedlimit.Class{ID: 2, Name: "login_account", Rate: ratelimit.Rate{Burst: loginAccount.burst, PerSecond: loginAccount.rate}, Slots: 1 << 16}
	sharedRedeem       = sharedlimit.Class{ID: 3, Name: "redeem_address", Rate: ratelimit.Rate{Burst: redeemClient.burst, PerSecond: redeemClient.rate}, Slots: 1 << 14}
)

const (
	sharedTicketID   = 4
	sharedMutationID = 5
)

// sharedClasses are the shared classes of one Handler: the fixed credential
// classes and the configured per-user classes.
type sharedClasses struct {
	loginAddress, loginAccount, redeem sharedlimit.Class
	ticket, mutation                   sharedlimit.Class
}

func newSharedClasses(l config.SharedLimits) sharedClasses {
	return sharedClasses{
		loginAddress: sharedLoginAddress,
		loginAccount: sharedLoginAccount,
		redeem:       sharedRedeem,
		ticket:       sharedlimit.Class{ID: sharedTicketID, Name: "ticket_issue", Rate: l.TicketIssue},
		mutation:     sharedlimit.Class{ID: sharedMutationID, Name: "project_mutation", Rate: l.ProjectMutation, FailOpen: true},
	}
}

type sharedKind int

const (
	sharedNone sharedKind = iota
	sharedTicket
	sharedMutation
)

// sharedUserKind classifies an authenticated browser route into a per-user
// shared class. TestSharedUserClassificationMatchesAuthzMatrix pins it against
// every route of the authorization matrix.
func sharedUserKind(r *http.Request) sharedKind {
	if r.Method != http.MethodPost {
		return sharedNone
	}
	p := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	for _, s := range p {
		if s == "" {
			return sharedNone
		}
	}
	if len(p) < 2 || p[0] != "v1" {
		return sharedNone
	}
	switch {
	case len(p) == 2 && p[1] == "node-enrollments":
		return sharedTicket
	case len(p) == 4 && p[1] == "nodes" && p[3] == "certificate-recovery":
		return sharedTicket
	case p[1] != "projects" || len(p) < 4:
		return sharedNone
	case len(p) == 4 && p[3] == "machines":
		return sharedMutation
	case len(p) == 6 && p[3] == "machines":
		switch p[5] {
		case "start", "wake", "suspend", "resume", "snapshots":
			return sharedMutation
		case "previews":
			return sharedTicket
		}
	case len(p) == 8 && p[3] == "machines":
		if (p[5] == "previews" && p[7] == "bootstrap-tickets") || ((p[5] == "desktops" || p[5] == "terminals" || p[5] == "file-transfers") && p[7] == "tickets") {
			return sharedTicket
		}
	case len(p) == 6 && p[3] == "snapshots" && (p[5] == "restore" || p[5] == "publications"):
		return sharedMutation
	case len(p) == 6 && p[3] == "publications" && p[5] == "restore":
		return sharedMutation
	}
	return sharedNone
}

// admitSharedUser charges the per-user shared class of an authenticated
// route, if it has one.
func (h *Handler) admitSharedUser(w http.ResponseWriter, r *http.Request, user string) bool {
	var class sharedlimit.Class
	switch sharedUserKind(r) {
	case sharedTicket:
		class = h.sharedClasses.ticket
	case sharedMutation:
		class = h.sharedClasses.mutation
	default:
		return true
	}
	return h.admitShared(w, r, func(w http.ResponseWriter, res sharedlimit.Result) { rateLimited(w, "user", res.RetryAfter) }, sharedlimit.Charge{Class: class, Key: "user:" + user})
}

// admitSharedCredential charges credential classes; a refusal is the login
// throttle's.
func (h *Handler) admitSharedCredential(w http.ResponseWriter, r *http.Request, charges ...sharedlimit.Charge) bool {
	return h.admitShared(w, r, func(w http.ResponseWriter, _ sharedlimit.Result) { throttled(w) }, charges...)
}

func (h *Handler) admitShared(w http.ResponseWriter, r *http.Request, refuse func(http.ResponseWriter, sharedlimit.Result), charges ...sharedlimit.Charge) bool {
	res, err := h.shared.Admit(r.Context(), charges...)
	if err != nil {
		open := true
		for _, c := range charges {
			open = open && c.Class.FailOpen
		}
		outcome := "fail_closed"
		if open {
			outcome = "fail_open"
		}
		slog.Warn("shared_request_limit", "class", charges[0].Class.Name, "outcome", outcome)
		if open {
			return true
		}
		w.Header().Set("Retry-After", "1")
		failure(w, http.StatusServiceUnavailable, "temporarily_unavailable")
		return false
	}
	if !res.Admitted {
		refuse(w, res)
		return false
	}
	return true
}

func sharedAddress(c sharedlimit.Class, r *http.Request) sharedlimit.Charge {
	return sharedlimit.Charge{Class: c, Key: requestClient(r)}
}

func (h *Handler) sharedAccount(key string) sharedlimit.Charge {
	return sharedlimit.Charge{Class: h.sharedClasses.loginAccount, Key: key}
}
