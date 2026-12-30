package cli

import (
	"testing"
	"time"
)

func TestLongDuration(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in    string
		want  time.Duration
		shown string // "" when it is refused
	}{
		{"90d", 90 * oneDay, "90d"},
		{"2160h", 90 * oneDay, "90d"},
		{"36h30m", 36*time.Hour + 30*time.Minute, "36h30m0s"},
		{"0", 0, "0"},
		{"0d", 0, "0"},
		{"1d12h", 36 * time.Hour, "36h0m0s"},
		{"-1h", 0, ""}, // not a token that never expires
		{"106751d", 106751 * oneDay, "106751d"},
		{"106752d", 0, ""}, // more than a time.Duration holds
		{"106751d24h", 0, ""},
		{"-1d", 0, ""},
		{"1d-1h", 0, ""},
		{"1d2d", 0, ""},
		{"1.5d", 0, ""},
		{"d", 0, ""},
		{"90", 0, ""},
		{"90 days", 0, ""},
		{"", 0, ""},
	}
	for _, tt := range tests {
		var got time.Duration
		d := newLongDuration(&got, 7*oneDay)
		if err := d.Set(tt.in); err != nil {
			if tt.shown != "" {
				t.Errorf("%q: %v", tt.in, err)
			} else if got != 7*oneDay {
				t.Errorf("%q is refused, and changed the value to %v", tt.in, got)
			}
			continue
		}
		if got != tt.want || d.String() != tt.shown {
			t.Errorf("%q: got %v, shown as %q, want %v and %q", tt.in, got, d, tt.want, tt.shown)
		}
	}
}
