package previewgateway

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/shapehost/shapebox/internal/guestpreview"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/streamlimit"
)

func poolRequest(host string) *http.Request {
	r := httptest.NewRequest("GET", "https://"+host+"/", nil)
	r.URL.Scheme = ""
	r.URL.Host = ""
	r.RequestURI = "/"
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.AddCookie(&http.Cookie{Name: CookieName, Value: "cookie"})
	return r
}

// M7-03: forged preview cookies and bootstrap tickets are authenticated before
// any pool slot is taken. Previously the 32 gateway slots were taken first, so
// anonymous requests held them for the whole authentication query.
func TestGatewayUnauthenticatedRequestsNeverHoldSlots(t *testing.T) {
	g, f, host := testGateway(t)
	entered := make(chan struct{}, 64)
	gate := make(chan struct{})
	f.attach = func() error {
		entered <- struct{}{}
		<-gate
		return machines.ErrUnauthorized
	}
	const forged = 40
	var wg sync.WaitGroup
	codes := make(chan int, forged)
	for i := 0; i < forged; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := httptest.NewRecorder()
			g.ServeHTTP(w, poolRequest(host))
			codes <- w.Code
		}()
	}
	for i := 0; i < forged; i++ {
		<-entered
	}
	if slots, _, _ := g.slots.InUse(); slots != 0 {
		t.Fatal("unauthenticated requests hold gateway slots", slots)
	}
	close(gate)
	wg.Wait()
	close(codes)
	for code := range codes {
		if code != 409 {
			t.Fatal("forged cookie status", code)
		}
	}
}

// One user or one project cannot occupy the gateway pool; the refusal is a
// typed 429, creates no attachment (SEC-10) and holds no slot.
func TestGatewayPerPrincipalSharesRefuseTyped(t *testing.T) {
	for _, c := range []struct {
		scope         streamlimit.Scope
		holdUser      func(int) string
		holdProject   func(int) string
		hold          int
		user, project string
	}{
		{streamlimit.ScopeUser, func(int) string { return "user-a" }, func(i int) string { return string(rune('p' + i)) }, 8, "user-a", "project-z"},
		// The project ceiling is the project share of the 16 node preview data
		// connections (8), not of the 32 gateway slots (16).
		{streamlimit.ScopeProject, func(i int) string { return string(rune('u' + i/4)) }, func(int) string { return "project-a" }, 8, "user-z", "project-a"},
	} {
		t.Run(string(c.scope), func(t *testing.T) {
			g, f, host := testGateway(t)
			f.a = machines.PreviewAttachment{Identity: guestpreview.Identity{Runtime: guestpreview.Runtime{ProjectID: c.project}, AttachmentID: "attachment"}, UserID: c.user}
			var held []func()
			for i := 0; i < c.hold; i++ {
				release, scope, ok := g.slots.Acquire(c.holdUser(i), c.holdProject(i))
				if !ok {
					t.Fatal("setup refused", i, scope)
				}
				held = append(held, release)
			}
			w := httptest.NewRecorder()
			g.ServeHTTP(w, poolRequest(host))
			var body struct{ Error, Scope string }
			if w.Code != 429 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Error != "preview_capacity" || body.Scope != string(c.scope) || w.Header().Get("Retry-After") == "" {
				t.Fatal("refusal", w.Code, w.Body.String())
			}
			if f.attached != 1 || f.created != 0 || f.released != 0 {
				t.Fatal("refused request created an attachment", f.attached, f.created, f.released)
			}
			if slots, _, _ := g.slots.InUse(); slots != c.hold {
				t.Fatal("refusal changed pool occupancy", slots)
			}
			// Another tenant can still attach while the flooding one is refused.
			other, scope, ok := g.slots.Acquire("user-other", "project-other")
			if !ok {
				t.Fatal("other tenant starved", scope)
			}
			other()
			for _, release := range held {
				release()
			}
			if slots, _, _ := g.slots.InUse(); slots != 0 {
				t.Fatal("leak", slots)
			}
		})
	}
}

// A slot taken after authentication is returned when the attach fails or
// panics before the stream is handed to the proxy (here: the open never
// reaches a node and the attachment is discarded).
func TestGatewaySlotReleasedWhenAttachFailsAfterSlot(t *testing.T) {
	for _, panics := range []bool{false, true} {
		g, f, host := testGateway(t)
		f.a = machines.PreviewAttachment{Identity: guestpreview.Identity{Runtime: guestpreview.Runtime{ProjectID: "project-a"}, AttachmentID: "attachment"}, UserID: "user-a"}
		f.discard = func() {
			if slots, _, _ := g.slots.InUse(); slots != 1 {
				t.Error("failed attach holds no slot", slots)
			}
			if panics {
				panic("store failure")
			}
		}
		w := httptest.NewRecorder()
		func() {
			defer func() {
				if recovered := recover(); (recovered != nil) != panics {
					t.Fatal("unexpected panic state", recovered)
				}
			}()
			g.ServeHTTP(w, poolRequest(host))
		}()
		if !panics && (w.Code != 409 || f.discarded != 1 || f.released != 0) {
			t.Fatal("failed attach", w.Code, f.discarded, f.released)
		}
		if slots, users, projects := g.slots.InUse(); slots != 0 || users != 0 || projects != 0 {
			t.Fatal("slot leaked", panics, slots, users, projects)
		}
		if n := g.broker.Pending(); n != 0 {
			t.Fatal("pairing leaked", panics, n)
		}
	}
}

// The production pool caps one project at the project share of the control
// plane's node preview data connections, so one project's previews cannot hold
// every data connection of the process.
func TestGatewayProjectShareBoundedByPreviewDataPool(t *testing.T) {
	total, user, project := newSlots(streamlimit.DefaultShares()).Limits()
	if total != PreviewStreamCapacity || project != previewrelay.DataCapacity/2 || user != 8 {
		t.Fatal(total, user, project)
	}
	if _, _, project = newSlots(streamlimit.Shares{UserPercent: 100, ProjectPercent: 100}).Limits(); project != previewrelay.DataCapacity {
		t.Fatal("full share", project)
	}
	g, _, _ := testGateway(t)
	var held []func()
	for i := 0; ; i++ {
		release, scope, ok := g.slots.Acquire(fmt.Sprint("user-", i%4), "project-a")
		if !ok {
			if scope != streamlimit.ScopeProject || i != previewrelay.DataCapacity/2 {
				t.Fatal("project flood", i, scope)
			}
			break
		}
		held = append(held, release)
	}
	for i := 0; i < previewrelay.DataCapacity/2; i++ {
		release, scope, ok := g.slots.Acquire(fmt.Sprint("user-b", i%4), "project-b")
		if !ok {
			t.Fatal("second project starved", i, scope)
		}
		held = append(held, release)
	}
	for _, release := range held {
		release()
	}
	if slots, users, projects := g.slots.InUse(); slots != 0 || users != 0 || projects != 0 {
		t.Fatal("leak", slots, users, projects)
	}
}
