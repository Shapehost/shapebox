//go:build integration

package httpapi

import (
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
)

// M7-03 resource exhaustion: anonymous or forged-cookie requests must never
// occupy the global operation-event stream pool. Previously a slot was taken
// before the session was authenticated, so requests with random cookies held
// slots for the duration of their authentication query and could starve
// legitimate subscribers with 429 responses.
func TestOperationSSEUnauthenticatedRequestsNeverHoldStreamSlots(t *testing.T) {
	f := newEventFixture(t)
	conn, e := f.db.Conn(f.ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	tx, e := conn.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	// Hold every authentication query so forged requests stay in flight.
	if _, e = tx.ExecContext(f.ctx, `LOCK TABLE auth_sessions IN ACCESS EXCLUSIVE MODE`); e != nil {
		t.Fatal(e)
	}
	var holderPID int
	if e = tx.QueryRowContext(f.ctx, `SELECT pg_backend_pid()`).Scan(&holderPID); e != nil {
		t.Fatal(e)
	}
	const forged = 40
	statuses := make(chan int, forged)
	var wg sync.WaitGroup
	for i := 0; i < forged; i++ {
		token, e := auth.GenerateToken()
		if e != nil {
			t.Fatal(e)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			request, e := http.NewRequestWithContext(f.ctx, "GET", f.server.URL+"/v1/projects/"+f.project+"/operations/"+f.operation+"/events", nil)
			if e != nil {
				statuses <- -1
				return
			}
			request.AddCookie(&http.Cookie{Name: "agents-cloud-dev", Value: token})
			response, e := http.DefaultClient.Do(request)
			if e != nil {
				statuses <- -1
				return
			}
			response.Body.Close()
			statuses <- response.StatusCode
		}()
	}
	// Wait until the forged requests are blocked inside authentication: this
	// fixture's backends (httpDatabase tags them with application_name) waiting
	// on the table lock. Lock waiters of another test process sharing the
	// database must not make up the count.
	deadline := time.Now().Add(5 * time.Second)
	for {
		var waiting int
		if e = f.db.QueryRowContext(f.ctx, `SELECT count(*) FROM pg_stat_activity WHERE wait_event_type='Lock' AND datname=current_database() AND application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid))`, holderPID).Scan(&waiting); e != nil {
			t.Fatal(e)
		}
		if waiting >= forged/2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("forged requests did not reach authentication: %d waiting", waiting)
		}
		time.Sleep(20 * time.Millisecond)
	}
	held, _, _ := f.handler.eventPool.InUse()
	if held != 0 {
		t.Fatalf("%d stream slots held by unauthenticated requests", held)
	}
	if e = tx.Rollback(); e != nil {
		t.Fatal(e)
	}
	wg.Wait()
	close(statuses)
	for status := range statuses {
		if status != 401 && status != 404 && status != 403 {
			t.Fatal("forged stream status", status)
		}
	}
	waitStreamSlots(t, f.handler, 0)
	response, cancel := f.open(t, "")
	defer cancel()
	defer response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatal("legitimate subscriber refused", response.StatusCode)
	}
}
