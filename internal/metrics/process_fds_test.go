package metrics

import (
	"errors"
	"math"
	"testing"
)

func TestBoundedDescriptorListing(t *testing.T) {
	for _, tc := range []struct {
		name    string
		entries int
		err     error
		want    int
	}{
		{"listing only", 1, nil, 0},
		{"at bound", maxCountedFDs + 1, nil, maxCountedFDs},
		{"overflow", maxCountedFDs + 2, nil, -1},
		{"missing listing handle", 0, nil, -1},
		{"partial failure", 12, errors.New("read failed"), -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := countOpenFDs(func(limit int) ([]string, error) {
				if limit != maxCountedFDs+2 {
					t.Fatal("unexpected listing limit", limit)
				}
				return make([]string, tc.entries), tc.err
			})
			if tc.want < 0 && !math.IsNaN(got) || tc.want >= 0 && got != float64(tc.want) {
				t.Fatalf("descriptor reading %v", got)
			}
		})
	}
}
