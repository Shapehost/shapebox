package nodeclient

import (
	"context"
	"time"
)

type HelperProbe func(context.Context, string) (string, error)

func (c *Client) SetHelperProbe(probe HelperProbe) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.helperProbe = probe
}

type helperObservation struct {
	Status          string `json:"status"`
	ReportedOnly    bool   `json:"reported_only"`
	Ready           bool   `json:"ready"`
	Scope           string `json:"scope"`
	PreflightStatus string `json:"preflight_status,omitempty"`
}

func observeHelper(ctx context.Context, path string, probe HelperProbe) helperObservation {
	result := helperObservation{Status: "unavailable", ReportedOnly: true, Ready: false, Scope: "observation_only"}
	if probe == nil {
		return result
	}
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	status, e := probe(ctx, path)
	if e != nil {
		return result
	}
	switch status {
	case "PreflightPassed", "Blocked", "NeedsReboot":
		result.Status = "available"
		result.PreflightStatus = status
	}
	return result
}
