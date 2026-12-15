package config

import (
	"errors"

	"github.com/shapehost/shapebox/internal/metrics"
)

// MetricsConfig enables an optional, separate, unauthenticated plain-HTTP
// Prometheus listener. It defaults to off and to loopback-only addresses; it
// must never be exposed publicly. allow_non_loopback is an explicit operator
// assertion that the address is on a protected scrape network.
type MetricsConfig struct {
	Listen           string `json:"listen"`
	AllowNonLoopback bool   `json:"allow_non_loopback,omitempty"`
}

func (c Config) validateMetrics() error {
	if c.Metrics == nil {
		return nil
	}
	if err := metrics.ValidateListen(c.Metrics.Listen, c.Metrics.AllowNonLoopback); err != nil {
		return err
	}
	port := listenerPort(c.Metrics.Listen)
	if port == listenerPort(c.Listen) || (c.Preview != nil && port == listenerPort(c.Preview.Listen)) {
		return errors.New("metrics requires a distinct listener port")
	}
	return nil
}
