package osv

import "testing"

func TestLowestFix(t *testing.T) {
	if got := lowestFix("1.2.0", []string{"2.0.1", "1.2.10", "1.2.9", "1.0.0"}); got != "1.2.9" {
		t.Fatalf("got %q", got)
	}
}
