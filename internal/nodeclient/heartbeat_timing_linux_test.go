package nodeclient

import "testing"

func TestHeartbeatSpacingBreaksOnInvalidAck(t *testing.T) {
	cp := newRevocationCP(t)
	c := cp.enrolled(t)
	if err := c.Heartbeat(t.Context()); err != nil {
		t.Fatal(err)
	}
	h := c.lastHeartbeat
	if h.post.IsZero() || h.ack.Before(h.post) || h.end.Before(h.ack) {
		t.Fatalf("invalid heartbeat timing: %+v", h)
	}
	cp.set(answerWith(200, "{}"))
	if err := c.Heartbeat(t.Context()); err == nil || c.lastHeartbeat != (heartbeatTiming{}) {
		t.Fatalf("invalid acknowledgement retained timing: %+v, err=%v", c.lastHeartbeat, err)
	}
}
