package nodeclient

import (
	"context"
	"net/http"
	"time"

	"github.com/shapehost/shapebox/internal/noderelay"
	"github.com/shapehost/shapebox/internal/streamlimit"
)

// DefaultRelayProjectPercent lets one project hold half of a relay
// connection's active streams: 1 of 2 desktop streams, 1 of 2 file streams
// and 2 of 4 preview streams, so a second project on the node can still
// attach while the first floods.
const DefaultRelayProjectPercent = 50

// Active stream bounds of one relay control connection.
const (
	desktopRelayStreams    = 2
	fileStreamRelayStreams = 2
	previewRelayStreams    = 4
)

func (c Config) relayProjectPercent() int {
	if c.RelayProjectPercent == 0 {
		return DefaultRelayProjectPercent
	}
	return c.RelayProjectPercent
}

// relayStreams admits the long-lived streams of one relay control connection:
// at most capacity in total and at most the project share per project. The
// project is the one named in the open request the control plane bound to its
// grant (guestdesktop/guestpreview Identity.ProjectID, guestfilestream
// Command.ProjectID). The node cannot attribute a stream to a user, so there
// is no per-user bound here; browser pools on the control plane bound users.
//
// A refusal is answered like the existing capacity refusal (Response.OK
// false, logged as open_capacity with the scope). A project-share refusal is
// typed noderelay.RefusalCapacity when the control plane announced it
// (openRefusal); the project bound is checked before the global one, so that
// answer depends only on the stream's own project and the control plane
// learns nothing about other projects' streams.
//
// Every method is called with the relay session's mutex held, the same mutex
// that guards the session's active-stream map: a stream id is admitted
// exactly when it is added to that map and released exactly when it is
// removed, so every exit path that removes the stream (close request, stream
// end, open failure, session end) releases its slot once.
type relayStreams struct {
	pool *streamlimit.Pool
	held map[string]func()
}

// relayStreamsHook observes each session's admission state (tests only).
var relayStreamsHook func(*relayStreams)

func newRelayStreams(capacity, percent int) *relayStreams {
	s := &relayStreams{pool: streamlimit.New(capacity, streamlimit.Shares{UserPercent: percent, ProjectPercent: percent}), held: map[string]func(){}}
	if relayStreamsHook != nil {
		relayStreamsHook(s)
	}
	return s
}

// admit takes a slot for stream id of project; an id already held is refused.
func (s *relayStreams) admit(id, project string) (streamlimit.Scope, bool) {
	if s.held[id] != nil {
		return streamlimit.ScopeGlobal, false
	}
	release, scope, ok := s.pool.AcquireProject(project)
	if !ok {
		return scope, false
	}
	s.held[id] = release
	return "", true
}

// release frees stream id's slot; releasing an id that holds none is a no-op.
func (s *relayStreams) release(id string) {
	if release := s.held[id]; release != nil {
		delete(s.held, id)
		release()
	}
}

// inUse reports held slots (tests and the drain check).
func (s *relayStreams) inUse() int {
	n, _, _ := s.pool.InUse()
	return n
}

// relayCloseWait bounds how long a desktop or file-stream close request waits
// for the stream to release its slot before it is answered. The control plane
// releases the machine's single desktop attachment (or the transfer) only
// after this answer, so a reattach of the same project that the control plane
// admits finds the slot free instead of racing the node's teardown (one slot
// per project by default). Teardown normally takes milliseconds; the bound is
// well below the control plane's 3 s close call, whose expiry would close the
// whole relay connection.
const relayCloseWait = time.Second

// awaitRelease waits for done (closed when the stream left the session and
// released its slot), at most relayCloseWait or until ctx ends.
func awaitRelease(ctx context.Context, done <-chan struct{}) {
	if done == nil {
		return
	}
	wait := time.NewTimer(relayCloseWait)
	defer wait.Stop()
	select {
	case <-done:
	case <-wait.C:
	case <-ctx.Done():
	}
}

// typedRefusals reports whether the control plane's upgrade response
// announced typed open refusals (noderelay.RefusalsHeader).
func typedRefusals(upgrade *http.Response) bool {
	return upgrade != nil && upgrade.Header.Get(noderelay.RefusalsHeader) == noderelay.RefusalCapacity
}

// openRefusal is Response.Refusal for a refused open: RefusalCapacity for a
// project-share refusal on a connection that announced typed refusals, and
// untyped otherwise (global bound, duplicate stream id, older control plane).
func openRefusal(refusals bool, scope streamlimit.Scope) string {
	if refusals && scope == streamlimit.ScopeProject {
		return noderelay.RefusalCapacity
	}
	return ""
}
