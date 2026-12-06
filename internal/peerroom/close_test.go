package peerroom

import "testing"

func TestSafeCloseCodeMapsReservedValues(t *testing.T) {
	for _, code := range []uint16{0, 1004, 1005, 1006, 1015, 1016, 2000, 2999} {
		if got := safeCloseCode(code); got != 1001 {
			t.Fatalf("safeCloseCode(%d) = %d, want 1001", code, got)
		}
	}
	for _, code := range []uint16{1000, 1001, 1008, 1009, 1011, 3000, 4999} {
		if got := safeCloseCode(code); got != code {
			t.Fatalf("safeCloseCode(%d) = %d, want unchanged", code, got)
		}
	}
}
