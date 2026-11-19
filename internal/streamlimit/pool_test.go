package streamlimit

import (
	"fmt"
	"sync"
	"testing"
)

func TestSharesValidateAndRound(t *testing.T) {
	for _, bad := range []Shares{{0, 50}, {25, 0}, {101, 101}, {60, 50}, {-1, 10}} {
		if bad.Validate() == nil {
			t.Fatal("accepted", bad)
		}
	}
	if e := DefaultShares().Validate(); e != nil {
		t.Fatal(e)
	}
	for _, c := range []struct{ total, user, project int }{{8, 2, 4}, {16, 4, 8}, {32, 8, 16}, {64, 16, 32}, {1, 1, 1}, {3, 1, 1}} {
		total, user, project := New(c.total, DefaultShares()).Limits()
		if total != c.total || user != c.user || project != c.project {
			t.Fatal(c, total, user, project)
		}
	}
}

func TestPoolRefusesEachBoundWithTypedScopeAndReleases(t *testing.T) {
	p := New(8, DefaultShares()) // user 2, project 4
	var held []func()
	take := func(user, project string, want Scope) {
		t.Helper()
		release, scope, ok := p.Acquire(user, project)
		if want == "" {
			if !ok {
				t.Fatalf("%s/%s refused by %s", user, project, scope)
			}
			held = append(held, release)
			return
		}
		if ok || scope != want {
			t.Fatalf("%s/%s: want refusal %s, got ok=%v scope=%s", user, project, want, ok, scope)
		}
	}
	take("alice", "p1", "")
	take("alice", "p1", "")
	take("alice", "p1", ScopeUser) // one user cannot exceed a quarter
	take("alice", "p2", ScopeUser) // the user share spans projects
	take("bob", "p1", "")
	take("bob", "p1", "")
	take("carol", "p1", ScopeProject) // one project cannot exceed half
	take("carol", "p2", "")
	take("dave", "p2", "")
	take("dave", "p2", "")
	take("erin", "p3", "")
	take("erin", "p3", ScopeGlobal)
	if slots, _, _ := p.InUse(); slots != 8 {
		t.Fatal("held", slots)
	}
	held[0]()
	held[0]() // idempotent: a double release must not free a foreign slot
	if slots, _, _ := p.InUse(); slots != 7 {
		t.Fatal("double release", slots)
	}
	take("alice", "p1", "")
	for _, release := range held {
		release()
	}
	if slots, users, projects := p.InUse(); slots != 0 || users != 0 || projects != 0 {
		t.Fatal("leak", slots, users, projects)
	}
}

func TestPoolConcurrentAcquireNeverExceedsBounds(t *testing.T) {
	p := New(16, DefaultShares())
	var wg sync.WaitGroup
	var mu sync.Mutex
	perUser := map[string]int{}
	perProject := map[string]int{}
	peak := 0
	for i := 0; i < 400; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			user, project := fmt.Sprint("u", i%7), fmt.Sprint("p", i%3)
			release, _, ok := p.Acquire(user, project)
			if !ok {
				return
			}
			mu.Lock()
			perUser[user]++
			perProject[project]++
			n, _, _ := p.InUse()
			if n > peak {
				peak = n
			}
			if perUser[user] > 4 || perProject[project] > 8 {
				t.Errorf("share exceeded user=%d project=%d", perUser[user], perProject[project])
			}
			perUser[user]--
			perProject[project]--
			mu.Unlock()
			release()
		}(i)
	}
	wg.Wait()
	if n, _, _ := p.InUse(); n != 0 || peak > 16 {
		t.Fatal(n, peak)
	}
}

// A pool feeding a smaller downstream relay pool never lets one project hold
// more than the project share of the downstream pool.
func TestNewWithinBoundsProjectByDownstreamShare(t *testing.T) {
	for _, c := range []struct {
		total, relay  int
		s             Shares
		user, project int
	}{
		{32, 16, DefaultShares(), 8, 8},    // preview gateway over the preview data pool
		{8, 16, DefaultShares(), 2, 4},     // desktop/file: the downstream pool is not binding
		{32, 16, Shares{100, 100}, 16, 16}, // one project may fill the downstream pool only when configured
		{32, 16, Shares{10, 20}, 3, 3},
		{4, 1, DefaultShares(), 1, 1},
	} {
		total, user, project := NewWithin(c.total, c.relay, c.s).Limits()
		if total != c.total || user != c.user || project != c.project {
			t.Fatal(c, total, user, project)
		}
		if project > max(1, c.relay*c.s.ProjectPercent/100) || user > project {
			t.Fatal("downstream share exceeded", c)
		}
	}
}

func TestAcquireProjectBoundsProjectsOnlyAndReleasesOnce(t *testing.T) {
	p := New(4, Shares{50, 50}) // project 2
	take := func(project string, want Scope) func() {
		t.Helper()
		release, scope, ok := p.AcquireProject(project)
		if want == "" && !ok || want != "" && (ok || scope != want) {
			t.Fatalf("%s: want %q, got ok=%v scope=%s", project, want, ok, scope)
		}
		return release
	}
	a1, a2 := take("a", ""), take("a", "")
	take("a", ScopeProject) // a flood from one project stops at its share
	b1 := take("b", "")     // while another project can still attach
	take("b", "")
	take("c", ScopeGlobal)
	// A project at its share is refused for its own share even when the pool
	// is also full: the reported scope never depends on other projects.
	take("a", ScopeProject)
	if _, users, projects := p.InUse(); users != 0 || projects != 2 {
		t.Fatal("project-only slots counted users", users, projects)
	}
	a1()
	a1()
	if slots, _, _ := p.InUse(); slots != 3 {
		t.Fatal("double release", slots)
	}
	take("c", "")()
	a2()
	b1()
	if slots, _, projects := p.InUse(); slots != 1 || projects != 1 {
		t.Fatal("release", slots, projects)
	}
}
