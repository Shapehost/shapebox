package userclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
)

type IdlePolicy struct {
	Version           int `json:"version"`
	IdleSeconds       int `json:"idle_seconds"`
	MaxRuntimeSeconds int `json:"max_runtime_seconds"`
}

func (p IdlePolicy) Valid() bool {
	return p.Version == 1 && (p.IdleSeconds == 0 || (p.IdleSeconds >= 60 && p.IdleSeconds <= 86400)) && (p.MaxRuntimeSeconds == 0 || (p.MaxRuntimeSeconds >= 60 && p.MaxRuntimeSeconds <= 604800))
}

// IdleAction sends one request. It never automatically repeats an ambiguous mutation.
func (c *Client) IdleAction(ctx context.Context, project, machine, action, lease, key string, ttl int, policy IdlePolicy) (json.RawMessage, error) {
	if e := c.authenticated(); e != nil {
		return nil, e
	}
	if !identifier.MatchString(project) || !identifier.MatchString(machine) {
		return nil, errors.New("project and machine IDs required")
	}
	path := "/v1/projects/" + url.PathEscape(project) + "/machines/" + url.PathEscape(machine)
	method := "POST"
	var body any = struct{}{}
	switch action {
	case "idle-policy":
		path += "/idle-policy"
		method = "GET"
	case "idle-policy-set":
		if !policy.Valid() {
			return nil, errors.New("invalid idle policy bounds")
		}
		path += "/idle-policy"
		body = policy
	case "wake":
		path += "/wake"
	case "keepalive":
		if len(key) == 0 || len(key) > 256 || ttl < 30 || ttl > 300 {
			return nil, errors.New("keepalive requires stable request key and TTL 30..300 seconds")
		}
		path += "/keepalive-leases"
		body = map[string]any{"key": key, "ttl_seconds": ttl}
	case "keepalive-renew", "keepalive-release":
		if !identifier.MatchString(lease) {
			return nil, errors.New("lease ID required")
		}
		path += "/keepalive-leases/" + url.PathEscape(lease)
		if action == "keepalive-renew" {
			if ttl < 30 || ttl > 300 {
				return nil, errors.New("lease TTL must be 30..300 seconds")
			}
			path += "/renew"
			body = map[string]int{"ttl_seconds": ttl}
		} else {
			path += "/release"
		}
	default:
		return nil, errors.New("unsupported idle action")
	}
	var raw []byte
	if method != "GET" {
		raw, _ = json.Marshal(body)
	}
	data, _, e := c.request(ctx, path, method, raw, true)
	return data, e
}

// ReportActivity sends one authenticated application activity report. Reuse the
// same reporter and sequence after an ambiguous reply; do not advance on polls.
func (c *Client) ReportActivity(ctx context.Context, project, machine, reporter string, generation, sequence int64) error {
	if e := c.authenticated(); e != nil {
		return e
	}
	if !identifier.MatchString(project) || !identifier.MatchString(machine) || len(reporter) == 0 || len(reporter) > 64 || strings.ContainsRune(reporter, 0) || generation < 1 || sequence < 1 {
		return errors.New("activity requires machine identity, reporter1..64 bytes, and positive generation/sequence")
	}
	raw, _ := json.Marshal(struct {
		Reporter   string `json:"reporter"`
		Generation int64  `json:"generation"`
		Sequence   int64  `json:"sequence"`
	}{reporter, generation, sequence})
	_, _, e := c.request(ctx, "/v1/projects/"+project+"/machines/"+machine+"/activity", "POST", raw, true)
	return e
}
