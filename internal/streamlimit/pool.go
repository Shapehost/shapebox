// Package streamlimit bounds long-lived browser streams and relay streams
// globally and per principal, so one user or one project cannot occupy a whole
// shared pool. Every pool is per process: fairness across control-plane
// processes or across nodes is out of scope (like the per-process ceilings of
// the request limits).
package streamlimit

import (
	"errors"
	"sync"
)

// Scope names the bound that refused an acquisition. It is returned to the
// browser as a typed refusal next to the pool's error code.
type Scope string

const (
	ScopeGlobal  Scope = "global"
	ScopeUser    Scope = "user"
	ScopeProject Scope = "project"
)

// Shares are the per-user and per-project fractions of every pool, in percent
// of the pool's global capacity. A share never rounds below one slot.
type Shares struct {
	UserPercent    int
	ProjectPercent int
}

// DefaultShares lets one user hold a quarter and one project half of any pool:
// at least four users or two projects are needed to exhaust it.
func DefaultShares() Shares { return Shares{UserPercent: 25, ProjectPercent: 50} }

func (s Shares) Validate() error {
	if s.UserPercent < 1 || s.ProjectPercent < 1 || s.UserPercent > 100 || s.ProjectPercent > 100 || s.UserPercent > s.ProjectPercent {
		return errors.New("stream shares require 1 <= user_percent <= project_percent <= 100")
	}
	return nil
}

func share(total, percent int) int {
	n := total * percent / 100
	if n < 1 {
		n = 1
	}
	return n
}

// Pool is a counting semaphore with per-user and per-project ceilings. Empty
// user or project identifiers are counted under their own empty key; callers
// pass authenticated identifiers only.
type Pool struct {
	mu                   sync.Mutex
	total, user, project int
	used                 int
	users, projects      map[string]int
}

// New panics on invalid input: pool sizes are compile-time constants and
// shares are validated at configuration load.
func New(total int, s Shares) *Pool {
	if total < 1 || s.Validate() != nil {
		panic("streamlimit: invalid pool")
	}
	return &Pool{total: total, user: share(total, s.UserPercent), project: share(total, s.ProjectPercent), users: map[string]int{}, projects: map[string]int{}}
}

// NewWithin is New for a pool whose every stream also occupies one slot of a
// downstream pool of capacity relay (a node relay data pool). The project
// ceiling is additionally bounded by the project share of the downstream pool
// and the user ceiling by the resulting project ceiling, so one project cannot
// hold more than its share of the downstream pool through this one, whatever
// the two capacities are.
func NewWithin(total, relay int, s Shares) *Pool {
	if relay < 1 {
		panic("streamlimit: invalid relay capacity")
	}
	p := New(total, s)
	p.project = min(p.project, share(relay, s.ProjectPercent))
	p.user = min(p.user, p.project)
	return p
}

// Acquire takes one slot or reports the first bound that refused it, checked
// global, then project, then user. The release function is idempotent and must
// be deferred by the caller on every exit path.
func (p *Pool) Acquire(user, project string) (func(), Scope, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.used >= p.total:
		return nil, ScopeGlobal, false
	case p.projects[project] >= p.project:
		return nil, ScopeProject, false
	case p.users[user] >= p.user:
		return nil, ScopeUser, false
	}
	p.used++
	p.users[user]++
	p.projects[project]++
	var once sync.Once
	return func() { once.Do(func() { p.release(user, project) }) }, "", true
}

// AcquireProject takes one slot bounded only per project and globally, for
// pools whose streams carry no attributable user (node relay streams). The
// project bound is checked first, so a ScopeProject refusal depends only on
// the project's own streams: a project at its share is refused the same way
// whether or not other projects fill the pool (the refusing scope may be
// reported to that project). The release function is idempotent and must run
// on every exit path.
func (p *Pool) AcquireProject(project string) (func(), Scope, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.projects[project] >= p.project:
		return nil, ScopeProject, false
	case p.used >= p.total:
		return nil, ScopeGlobal, false
	}
	p.used++
	p.projects[project]++
	var once sync.Once
	return func() { once.Do(func() { p.releaseProject(project) }) }, "", true
}

func (p *Pool) releaseProject(project string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.used--
	if p.projects[project]--; p.projects[project] <= 0 {
		delete(p.projects, project)
	}
}

func (p *Pool) release(user, project string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.used--
	if p.users[user]--; p.users[user] <= 0 {
		delete(p.users, user)
	}
	if p.projects[project]--; p.projects[project] <= 0 {
		delete(p.projects, project)
	}
}

// Limits returns the global, per-user and per-project ceilings.
func (p *Pool) Limits() (total, user, project int) { return p.total, p.user, p.project }

// InUse returns the number of held slots and of distinct users and projects
// holding them; tests use it to prove release on every exit path.
func (p *Pool) InUse() (slots, users, projects int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.used, len(p.users), len(p.projects)
}
