package config

import "github.com/shapehost/shapebox/internal/streamlimit"

// StreamSharesConfig caps how much of every long-lived browser stream pool
// (operation events, terminal, desktop, file-stream and preview) one user and
// one project may hold, in percent of the pool. Omitted means
// streamlimit.DefaultShares (25 % per user, 50 % per project).
type StreamSharesConfig struct {
	UserPercent    int `json:"user_percent"`
	ProjectPercent int `json:"project_percent"`
}

// StreamShares returns the validated configured shares or the safe defaults.
func (c Config) StreamShares() streamlimit.Shares {
	if c.Streams == nil {
		return streamlimit.DefaultShares()
	}
	return streamlimit.Shares{UserPercent: c.Streams.UserPercent, ProjectPercent: c.Streams.ProjectPercent}
}

func (c Config) validateStreams() error {
	return c.StreamShares().Validate()
}
