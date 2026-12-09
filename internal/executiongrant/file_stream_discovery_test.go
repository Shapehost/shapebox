package executiongrant

import (
	fs "github.com/shapehost/shapebox/internal/guestfilestream"
	"testing"
	"time"
)

func TestFileStreamDiscoveryDomainAndChallenge(t *testing.T) {
	s := testSigner(t)
	c, _, now := streamFixture()
	runtime := c.Runtime
	runtime.GuestBootID = ""
	runtime.AgentEpoch = ""
	d := fs.Discovery{Version: 2, TransferID: c.TransferID, ChallengeID: c.TransferID, Runtime: runtime}
	g, e := s.SignFileStreamDiscovery(d, now, now.Add(30*time.Second))
	if e != nil || VerifyFileStreamDiscovery(s.PublicKey(), g, d, now) != nil {
		t.Fatal(e)
	}
	changed := d
	changed.ChallengeID = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if VerifyFileStreamDiscovery(s.PublicKey(), g, changed, now) == nil {
		t.Fatal("changed challenge")
	}
	if VerifyFileStreamFor(s.PublicKey(), g, FileStreamPrepareScope, c, nil, now) == nil {
		t.Fatal("discovery used for prepare")
	}
	ordinary, e := s.SignFileStream(FileStreamPrepareScope, c, nil, now, now.Add(time.Second))
	if e != nil || VerifyFileStreamDiscovery(s.PublicKey(), ordinary, d, now) == nil {
		t.Fatal("prepare used for discovery")
	}
	if _, e = s.SignFileStreamDiscovery(d, now, now.Add(31*time.Second)); e == nil {
		t.Fatal("long lease")
	}
	if VerifyFileStreamDiscovery(s.PublicKey(), g, d, g.Payload.ExpiresAt) == nil {
		t.Fatal("expired")
	}
}
