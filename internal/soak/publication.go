package soak

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/shapehost/shapebox/internal/userclient"
)

// PublicationSeed identifies a pre-existing, disposable test image. Its
// publication is never created, canceled or deleted by the harness.
type PublicationSeed struct {
	ID                   string `json:"id"`
	SourceManifestSHA256 string `json:"source_manifest_sha256"`
	MarkerSHA256         string `json:"marker_sha256"`
}

var (
	publicationHexID          = regexp.MustCompile("^[0-9a-f]{32}$")
	publicationDigest         = regexp.MustCompile("^[0-9a-f]{64}$")
	errPublicationUnconfirmed = errors.New("publication restore admission unresolved")
	errPublicationSeed        = errors.New("publication seed does not match")
	errPublicationMarker      = errors.New("restored publication marker does not match")
)

func (s PublicationSeed) valid() bool {
	return publicationHexID.MatchString(s.ID) && publicationDigest.MatchString(s.SourceManifestSHA256) && publicationDigest.MatchString(s.MarkerSHA256)
}

func (s PublicationSeed) matches(project string, data json.RawMessage) bool {
	var p struct {
		ID      string `json:"id"`
		Project string `json:"project_id"`
		Source  string `json:"source_manifest_sha256"`
		State   string `json:"state"`
	}
	return s.valid() && json.Unmarshal(data, &p) == nil && p.ID == s.ID && p.Project == project &&
		p.Source == s.SourceManifestSHA256 && (p.State == "verified" || p.State == "released")
}

func (a *UserAPI) RestorePublication(ctx context.Context, seed PublicationSeed) (string, string, error) {
	if a.cfg.Mix.PublicationRestore <= 0 || a.cfg.PublicationSeed == nil || *a.cfg.PublicationSeed != seed || !seed.valid() {
		return "", "", errPublicationSeed
	}
	data, err := a.read(ctx, func(c *userclient.Client) (json.RawMessage, error) {
		return c.Get(ctx, a.cfg.Project, "publication", seed.ID)
	})
	if err != nil {
		return "", "", err
	}
	if !seed.matches(a.cfg.Project, data) {
		return "", "", errPublicationSeed
	}
	data, err = a.mutate(ctx, func(c *userclient.Client, name string) (json.RawMessage, error) {
		// Keep the same client, request file and key through one bounded
		// replay. Returning a later login error to mutate would rotate the
		// client and submit a fresh key for a possibly admitted fork.
		raw, first := c.Mutate(ctx, name, a.cfg.Project, "publication-restore", seed.ID)
		if first == nil || first.Error() == "login required" {
			return raw, first
		}
		var refusal *userclient.APIError
		if errors.As(first, &refusal) && refusal.Status >= 400 && refusal.Status < 500 && refusal.Status != 408 {
			return nil, first
		}
		if ctx.Err() == nil {
			if replay, retryErr := c.ReplayPublicationRestore(ctx, name, a.cfg.Project, seed.ID); retryErr == nil {
				return replay, nil
			}
		}
		return nil, errors.Join(errPublicationUnconfirmed, ctx.Err())
	})
	if err != nil {
		return "", "", err
	}
	id, op, err := decodeRestore(data)
	if err != nil {
		return "", "", errPublicationUnconfirmed
	}
	return id, op, nil
}

// Check the pre-existing marker before any workload or canary writes.
const publicationProbe = `p=/data/.shapebox-soak-seed
[ -f "$p" ] && [ ! -L "$p" ] || exit 1
sum=$(sha256sum < "$p") || exit 1
[ "${sum%% *}" = "$1" ]`

func (r *Runner) publicationRestore(ctx context.Context, w int) bool {
	seed := r.Cfg.PublicationSeed
	if r.Cfg.Mix.PublicationRestore <= 0 || seed == nil || !seed.valid() || !r.fleet.reserveCreate(r.Cfg.MaxMachines) {
		return false
	}
	start := time.Now()
	id, op, err := r.API.RestorePublication(ctx, *seed)
	if err != nil {
		if errors.Is(err, errPublicationUnconfirmed) {
			// Keep the slot charged. There is no confirmed ID to delete.
			// Stop new work and let the drain handle known machines.
			r.fleet.mu.Lock()
			r.fleet.pending--
			r.fleet.unconfirmed++
			r.fleet.mu.Unlock()
			r.keepMu.Lock()
			if r.stopSteady != nil {
				r.stopSteady()
			}
			r.keepMu.Unlock()
		} else {
			r.fleet.cancelCreate()
		}
		r.record(w, "publication_restore", nil, op, start, err)
		return true
	}
	// Track the fork before waiting, including on timeout or cancellation.
	m := r.fleet.addCreated(id)
	state, err := r.wait(ctx, id, start, "running")
	r.fleet.observe(m, state)
	if err == nil {
		var code int
		code, err = r.API.Exec(ctx, id, []string{"/bin/sh", "-c", publicationProbe, "soak", seed.MarkerSHA256}, r.Cfg.ExecTimeout.Duration)
		if err == nil && code != 0 {
			err = errPublicationMarker
		}
	}
	r.record(w, "publication_restore", m, op, start, err)
	if err == nil {
		r.afterCreate(ctx, w, m)
	} else if !r.fleet.isKept(m) {
		// Quarantine an unverified fork from other workers until drain.
		state = "unknown"
	}
	r.fleet.release(m, state, false)
	return true
}

func runPublicationCheck(info RunInfo, events []Event) Check {
	n, failures := 0, 0
	for _, e := range events {
		if e.Action != "publication_restore" {
			continue
		}
		if e.Outcome != "success" || e.Error != "" || !validMachineLabel(e.Machine) || !publicationHexID.MatchString(e.Operation) || !info.duringSteady(e.Phase, e.Time) {
			failures++
		} else {
			n++
		}
	}
	return Check{Name: "run_publication_restores", Target: info.RunID, Status: statusOf(n > 0 && failures == 0),
		Final: float64(n), Limit: "> 0 verified steady publication restores and no failed restores"}
}
