package utils

import (
	"math"
	"testing"
)

func TestFindInSliceOverflow(t *testing.T) {
	tests := []struct {
		name      string
		x         []int
		target    int
		wantIdx   int
		wantFound bool
	}{
		{
			name:      "target present after negative min values",
			x:         []int{math.MinInt, math.MinInt + 1, 1},
			target:    1,
			wantIdx:   2,
			wantFound: true,
		},
		{
			name:      "target absent between min and max",
			x:         []int{math.MinInt, math.MaxInt},
			target:    0,
			wantIdx:   1,
			wantFound: false,
		},
		{
			name:      "single min element with positive target",
			x:         []int{math.MinInt},
			target:    1,
			wantIdx:   1,
			wantFound: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotIdx, gotFound := FindInSlice(tc.x, tc.target)
			if gotIdx != tc.wantIdx || gotFound != tc.wantFound {
				t.Fatalf("FindInSlice(%v, %d) = (%d, %v), want (%d, %v)",
					tc.x, tc.target, gotIdx, gotFound, tc.wantIdx, tc.wantFound)
			}
		})
	}
}
