package httpapi

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func testLoginThrottle() (*throttle, *fakeClock) {
	c := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	t := newLoginThrottle()
	t.now = c.now
	t.global.last = c.t
	return t, c
}
func requestFrom(remote string) *http.Request {
	r := httptest.NewRequest("POST", "/v1/login", nil)
	r.RemoteAddr = remote
	return r
}

func TestLoginThrottleIsolatesClientAddresses(t *testing.T) {
	th, _ := testLoginThrottle()
	attacker := requestFrom("192.0.2.1:4000")
	for i := 0; i < int(loginClient.burst); i++ {
		if !th.admitClient(attacker) {
			t.Fatal("client burst refused early", i)
		}
	}
	for i := 0; i < 100; i++ {
		if th.admitClient(attacker) {
			t.Fatal("flooding client admitted beyond its bucket")
		}
	}
	// The process-wide bucket used to refuse everyone here.
	if !th.admitClient(requestFrom("198.51.100.7:5000")) {
		t.Fatal("another client starved by one address")
	}
	// Refused attempts never spent the global ceiling.
	if got := th.global.tokens; got != loginGlobal.burst-float64(loginClient.burst)-1 {
		t.Fatal("refused client attempts charged the global bucket", got)
	}
}

func TestLoginThrottleAccountBucketsNormalizeAndIsolate(t *testing.T) {
	th, clock := testLoginThrottle()
	variants := []string{"victim@example.test", "VICTIM@example.test", "  Victim@Example.Test\t"}
	for i := 0; i < int(loginAccount.burst); i++ {
		if !th.admitAccount(emailThrottleKey(variants[i%len(variants)])) {
			t.Fatal("account burst refused early", i)
		}
	}
	for _, v := range variants {
		if th.admitAccount(emailThrottleKey(v)) {
			t.Fatal("case or whitespace variant bypassed the account bucket", v)
		}
	}
	if !th.admitAccount(emailThrottleKey("other@example.test")) {
		t.Fatal("another account starved by one targeted account")
	}
	clock.advance(time.Duration(float64(time.Second) / loginAccount.rate))
	if !th.admitAccount(emailThrottleKey("victim@example.test")) {
		t.Fatal("account bucket did not refill")
	}
	// The key is a digest: submitted identifiers are not retained.
	for key := range th.accounts.m {
		if len(key) != len("email:")+32 {
			t.Fatal("raw identifier retained", key)
		}
	}
}

func TestLoginThrottleGlobalCeiling(t *testing.T) {
	th, clock := testLoginThrottle()
	for i := 0; i < int(loginGlobal.burst); i++ {
		if !th.admitClient(requestFrom(fmt.Sprintf("203.0.113.%d:1", i))) {
			t.Fatal("global burst refused early", i)
		}
	}
	if th.admitClient(requestFrom("198.51.100.200:1")) {
		t.Fatal("global ceiling missing")
	}
	clock.advance(time.Second)
	if !th.admitClient(requestFrom("198.51.100.201:1")) {
		t.Fatal("global ceiling did not refill")
	}
}

func TestClientKeyGroupsIPv6Subscribers(t *testing.T) {
	for _, same := range [][2]string{
		{"[2001:db8:1:2::1]:443", "[2001:db8:1:2:ffff:ffff:ffff:ffff]:80"},
		{"[::ffff:192.0.2.7]:1", "192.0.2.7:2"},
		{"[fe80::1%en0]:1", "[fe80::2%en1]:2"},
	} {
		if clientKey(same[0]) != clientKey(same[1]) {
			t.Fatal("not grouped", same)
		}
	}
	for _, different := range [][2]string{
		{"[2001:db8:1:2::1]:443", "[2001:db8:1:3::1]:443"},
		{"192.0.2.7:1", "192.0.2.8:1"},
	} {
		if clientKey(different[0]) == clientKey(different[1]) {
			t.Fatal("merged", different)
		}
	}
}

func TestLoginThrottleMapsStayBounded(t *testing.T) {
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	for _, k := range []*keyedBuckets{newKeyedBuckets(loginClient, 64), newKeyedBuckets(loginAccount, 64)} {
		for i := 0; i < 50*64; i++ {
			k.take(fmt.Sprint("key-", i), clock.now())
			clock.advance(time.Millisecond)
			if len(k.m) > 64 {
				t.Fatal("unbounded", len(k.m))
			}
		}
	}
}

// Account buckets are created only after the client and global buckets
// admitted a request, so new keys arrive at most at loginGlobal.rate. Evicting
// a drained victim bucket then needs throttleKeys newer keys, which takes
// longer than the victim needs to refill: eviction never grants extra attempts.
func TestLoginThrottleEvictionNeverRefillsEarly(t *testing.T) {
	if float64(throttleKeys)/loginGlobal.rate < loginAccount.burst/loginAccount.rate {
		t.Fatal("throttleKeys/globalRate must cover a full account refill")
	}
	th, clock := testLoginThrottle()
	victim := emailThrottleKey("victim@example.test")
	for th.admitAccount(victim) {
	}
	drained := clock.now()
	refill := time.Duration(loginAccount.burst / loginAccount.rate * float64(time.Second))
	step := time.Duration(float64(time.Second) / loginGlobal.rate)
	for i := 0; i < 2*throttleKeys; i++ {
		clock.advance(step)
		th.admitAccount(fmt.Sprint("account-", i))
		if _, kept := th.accounts.m[victim]; !kept && clock.now().Sub(drained) < refill {
			t.Fatalf("drained victim evicted after %s, before its %s refill", clock.now().Sub(drained), refill)
		}
	}
	if _, kept := th.accounts.m[victim]; kept {
		t.Fatal("eviction never reached the victim; test does not exercise it")
	}
}
