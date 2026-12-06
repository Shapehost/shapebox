package snapshotstore

import "testing"

// MaxConns sizes the connection pool: 0 keeps the historical 2, and values
// outside 1..MaxStoreConns are refused.
func TestConfigMaxConns(t *testing.T) {
	for _, n := range []int{-1, MaxStoreConns + 1} {
		c := config("http://127.0.0.1:1234")
		c.MaxConns = n
		if s, e := New(c, credentials()); e != ErrInvalid {
			if s != nil {
				s.Close()
			}
			t.Fatal("accepted", n, e)
		}
	}
	for n, want := range map[int]int{0: 2, 1: 1, 12: 12, MaxStoreConns: MaxStoreConns} {
		c := config("http://127.0.0.1:1234")
		c.MaxConns = n
		s, e := New(c, credentials())
		if e != nil {
			t.Fatal(n, e)
		}
		if s.transport.MaxConnsPerHost != want || s.transport.MaxIdleConnsPerHost != want {
			t.Fatal(n, s.transport.MaxConnsPerHost, s.transport.MaxIdleConnsPerHost)
		}
		s.Close()
	}
}
