// Package ratelimit provides token buckets and bounded keyed bucket sets for
// request-rate limiting. Types are not safe for concurrent use; callers hold
// one mutex across the buckets they charge together.
package ratelimit

import (
	"errors"
	"math"
	"time"
)

// Rate is a token-bucket refill rate with a burst capacity.
type Rate struct {
	Burst     float64
	PerSecond float64
}

// MaxBurst and MaxPerSecond bound configured rates so arithmetic stays exact
// in float64 and a typo cannot silently disable a limit.
const (
	MaxBurst     = 1_000_000
	MaxPerSecond = 1_000_000
)

func (r Rate) Validate() error {
	if !(r.Burst >= 1 && r.Burst <= MaxBurst && r.Burst == math.Trunc(r.Burst)) || !(r.PerSecond > 0 && r.PerSecond <= MaxPerSecond) {
		return errors.New("rate requires an integer burst in 1..1000000 and 0 < per_second <= 1000000")
	}
	return nil
}

// RefillTime is how long an empty bucket needs to become full again.
func (r Rate) RefillTime() time.Duration {
	return time.Duration(r.Burst / r.PerSecond * float64(time.Second))
}

// Bucket is a token bucket. The zero Bucket is empty at the zero time, which
// refills to full on the first Take; NewBucket starts it full at a given time.
type Bucket struct {
	tokens float64
	last   time.Time
}

func NewBucket(r Rate, now time.Time) Bucket { return Bucket{tokens: r.Burst, last: now} }

func (b *Bucket) refill(r Rate, now time.Time) {
	if b.last.IsZero() {
		b.tokens, b.last = r.Burst, now
		return
	}
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens += elapsed * r.PerSecond
		b.last = now
	}
	if b.tokens > r.Burst {
		b.tokens = r.Burst
	}
}

// Take spends one token. On refusal it reports how long until one token is
// available; a refused Take spends nothing.
func (b *Bucket) Take(r Rate, now time.Time) (bool, time.Duration) {
	b.refill(r, now)
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, time.Duration((1 - b.tokens) / r.PerSecond * float64(time.Second))
}

// Full reports whether the bucket holds its whole burst at now, the only state
// in which forgetting it is indistinguishable from keeping it.
func (b *Bucket) Full(r Rate, now time.Time) bool {
	return b.tokens+math.Max(0, now.Sub(b.last).Seconds())*r.PerSecond >= r.Burst
}

// Tokens returns the tokens available at now without spending any.
func (b *Bucket) Tokens(r Rate, now time.Time) float64 {
	c := *b
	c.refill(r, now)
	return c.tokens
}

// SweepInterval bounds how often a full Keyed set scans for full buckets, so
// a flood of new keys costs at most one O(max) scan per interval.
const SweepInterval = 250 * time.Millisecond

// Keyed is a bounded set of per-key buckets sharing one Rate.
//
// Memory: at most Max keys are tracked. A bucket is forgotten only when it is
// Full, so eviction never refunds tokens to a key that spent them. When the
// set is full of non-full buckets, new keys share one overflow bucket with the
// same Rate until a sweep frees space: a flood of fresh keys can then refuse
// other fresh keys, but never resets an attacked key and never grows memory.
//
// An untracked key may have spent from the overflow bucket, and the set does
// not remember which keys did. A key that gets its own bucket therefore
// starts at the overflow bucket's current level, not full, so overflow debt
// survives the transition (reported in the PR #388 review: a client that
// drained the overflow bucket was otherwise handed a fresh full bucket after
// the next sweep). Invariant: the bucket a key is charged to (own or overflow)
// never holds more tokens than a bucket charged only by that key's admissions
// would, so a key never gets more than Burst + PerSecond*t admissions in any
// interval t. The cost is that fresh keys inherit a drained overflow bucket's
// level until it refills (Rate.RefillTime).
type Keyed struct {
	rate      Rate
	max       int
	m         map[string]*Bucket
	overflow  Bucket
	lastSweep time.Time
	// Overflowed counts admissions and refusals charged to the overflow bucket.
	Overflowed uint64
}

func NewKeyed(r Rate, max int) *Keyed {
	if max < 1 || r.Validate() != nil {
		panic("ratelimit: invalid keyed set")
	}
	return &Keyed{rate: r, max: max, m: make(map[string]*Bucket, min(max, 1024))}
}

// Len is the number of keys holding their own bucket.
func (k *Keyed) Len() int { return len(k.m) }

// Take charges key, creating its bucket when there is room.
func (k *Keyed) Take(key string, now time.Time) (bool, time.Duration) {
	b := k.m[key]
	if b == nil {
		if len(k.m) >= k.max {
			k.sweep(now)
		}
		if len(k.m) >= k.max {
			k.Overflowed++
			return k.overflow.Take(k.rate, now)
		}
		k.overflow.refill(k.rate, now)
		b = &Bucket{tokens: k.overflow.tokens, last: k.overflow.last}
		k.m[key] = b
	}
	return b.Take(k.rate, now)
}

// Tokens reports the tokens a key could spend at now (a missing key is full).
func (k *Keyed) Tokens(key string, now time.Time) float64 {
	if b := k.m[key]; b != nil {
		return b.Tokens(k.rate, now)
	}
	return k.rate.Burst
}

func (k *Keyed) sweep(now time.Time) {
	if !k.lastSweep.IsZero() && now.Sub(k.lastSweep) >= 0 && now.Sub(k.lastSweep) < SweepInterval {
		return
	}
	k.lastSweep = now
	for key, b := range k.m {
		if b.Full(k.rate, now) {
			delete(k.m, key)
		}
	}
}
