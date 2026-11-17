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
