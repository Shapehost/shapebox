package nodeclient

import "github.com/ccycv/agents-cloud/internal/streamlimit"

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
// false, logged as open_capacity with the scope); the control plane learns
// nothing about which other project holds the streams.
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
