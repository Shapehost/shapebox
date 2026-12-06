package nodeclient

import (
	"errors"
	"time"
)

// Byte publication retries back off per publication (SNP-57), like restore
// imports (publicationRestoreBackoff). A publication that keeps failing would
// otherwise re-read its source and its stored chunks on every 2 s worker pass.
// Only the byte publication step waits: cancellation discovery and handling,
// receipt lookups, completion and release acknowledgements run every pass.
const (
	publicationPublishBackoffBase = 15 * time.Second
	publicationPublishBackoffMax  = 10 * time.Minute
)

func publicationPublishBackoff(failures int) time.Duration {
	d := publicationPublishBackoffBase
	for i := 1; i < failures && d < publicationPublishBackoffMax; i++ {
		d *= 2
	}
	return min(d, publicationPublishBackoffMax)
}

// errPublicationPublishDeferred keeps the pass failed, so the worker's error
// signal stays as it was while the publication is held.
var errPublicationPublishDeferred = errors.New("publication byte retry deferred after failure; intent and charges retained")

// publicationPublishFailureRecord is in-memory only (guarded by publicationMu).
// It only spaces out retries; it is never authority, and a node-agent restart
// simply retries at once.
type publicationPublishFailureRecord struct {
	failures  int
	notBefore time.Time
}

func (c *Client) publicationPublishTime() time.Time {
	if c.publicationPublishClock != nil {
		return c.publicationPublishClock()
	}
	return time.Now()
}

func (c *Client) publicationPublishDeferred(id string) bool {
	r := c.publicationPublishFailures[id]
	return r != nil && c.publicationPublishTime().Before(r.notBefore)
}

func (c *Client) publicationPublishFailed(id string) {
	if c.publicationPublishFailures == nil {
		c.publicationPublishFailures = map[string]*publicationPublishFailureRecord{}
	}
	r := c.publicationPublishFailures[id]
	if r == nil {
		r = &publicationPublishFailureRecord{}
		c.publicationPublishFailures[id] = r
	}
	r.failures++
	r.notBefore = c.publicationPublishTime().Add(publicationPublishBackoff(r.failures))
}

// prunePublicationPublishFailures forgets publications that no longer need
// byte publication: gone from the journal, verified, or canceled.
func (c *Client) prunePublicationPublishFailures(records map[string]publicationState) {
	for id := range c.publicationPublishFailures {
		if s, ok := records[id]; !ok || s.Result != nil || s.Cancellation != nil {
			delete(c.publicationPublishFailures, id)
		}
	}
}
