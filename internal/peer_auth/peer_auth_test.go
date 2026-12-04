package peer_auth

import (
	"encoding/hex"
	"fmt"
	"testing"
)

// TestProofsVerifyOnlyForTheSameSecretAndParts checks that a proof only verifies with the same secret and parts.
func TestProofsVerifyOnlyForTheSameSecretAndParts(t *testing.T) {
	secret := NewSecret("secret")
	parts := []string{"mesh/2 accept", "a", "b", "n1", "n2"}
	proof := secret.Sign(parts...)
	if len(proof) != 64 {
		t.Errorf("proof length = %d, want 64", len(proof))
	}
	if !secret.Verify(parts, proof) {
		t.Errorf("the same secret and parts did not verify")
	}
	for _, test := range []struct {
		name  string
		parts []string
		proof string
	}{
		{"other label", []string{"mesh/2 dial", "a", "b", "n1", "n2"}, proof},
		{"other nonce", []string{"mesh/2 accept", "a", "b", "n1", "n3"}, proof},
		{"bytes moved between parts", []string{"mesh/2 accept", "ab", "", "n1", "n2"}, proof},
		{"non hex proof", parts, "zz"},
		{"empty proof", parts, ""},
	} {
		if secret.Verify(test.parts, test.proof) {
			t.Errorf("%s verified", test.name)
		}
	}
	if NewSecret("other").Verify(parts, proof) {
		t.Errorf("another secret verified the proof")
	}
}

// TestNoncesAreAcceptedOnceAndTimestampsOnlyWhenFresh checks that nonces are accepted once and timestamps only when fresh.
func TestNoncesAreAcceptedOnceAndTimestampsOnlyWhenFresh(t *testing.T) {
	nonces := &Nonces{}
	if !nonces.FirstUse("a", 1_000, 1_000) {
		t.Errorf("the first use of a was refused")
	}
	if nonces.FirstUse("a", 1_000, 1_001) {
		t.Errorf("a was accepted twice")
	}
	if !nonces.FirstUse("b", 1_000, 1_001) {
		t.Errorf("the first use of b was refused")
	}
	for _, test := range []struct {
		timestamp uint64
		now       uint64
		want      bool
	}{
		{100_000, 100_000 + MaxSkewMS, true},
		{100_000 + MaxSkewMS, 100_000, true},
		{100_000, 100_001 + MaxSkewMS, false},
	} {
		if got := Fresh(test.timestamp, test.now); got != test.want {
			t.Errorf("fresh(%d, %d) = %t, want %t", test.timestamp, test.now, got, test.want)
		}
	}
	first := Nonce()
	second := Nonce()
	if first == second {
		t.Errorf("two nonces are equal")
	}
	if len(first) != 32 || len(second) != 32 {
		t.Errorf("nonce lengths = %d / %d, want 32 / 32", len(first), len(second))
	}
}

// TestMessagePrefixesEachPartWithItsLength checks the byte shape of message (an empty part still uses 4 bytes).
func TestMessagePrefixesEachPartWithItsLength(t *testing.T) {
	got := message([]string{"", "a", "ab"})
	want := []byte{
		0, 0, 0, 0,
		0, 0, 0, 1, 'a',
		0, 0, 0, 2, 'a', 'b',
	}
	if string(got) != string(want) {
		t.Errorf("message = %s, want %s", hex.EncodeToString(got), hex.EncodeToString(want))
	}
	if len(message(nil)) != 0 {
		t.Errorf("message(nil) = %s, want empty", hex.EncodeToString(message(nil)))
	}
}

// TestDecodeHexAcceptsWhatRustAccepts checks the accepted hex forms,
// including the '+' prefix on a byte pair.
func TestDecodeHexAcceptsWhatRustAccepts(t *testing.T) {
	for _, test := range []struct {
		value string
		want  []byte
		ok    bool
	}{
		{"", []byte{}, true},
		{"00ff", []byte{0x00, 0xff}, true},
		{"AABB", []byte{0xaa, 0xbb}, true},
		{"+f", []byte{0x0f}, true},
		{"+0+1", []byte{0x00, 0x01}, true},
		{"abc", nil, false},
		{"zz", nil, false},
		{"f+", nil, false},
		{"++", nil, false},
		{"-f", nil, false},
	} {
		got, ok := decodeHex(test.value)
		if ok != test.ok {
			t.Errorf("decodeHex(%q) ok = %t, want %t", test.value, ok, test.ok)
			continue
		}
		if ok && string(got) != string(test.want) {
			t.Errorf("decodeHex(%q) = %x, want %x", test.value, got, test.want)
		}
	}
	tooLong := make([]byte, 130)
	for index := range tooLong {
		tooLong[index] = 'a'
	}
	if _, ok := decodeHex(string(tooLong)); ok {
		t.Errorf("decodeHex accepted %d characters", len(tooLong))
	}
}

func TestSecretRejectsAnEmptyKey(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Errorf("NewSecret(\"\") did not panic")
		}
	}()
	NewSecret("")
}

// TestNoncesDropExpiredAndOldestHalf checks both cleanup branches of FirstUse.
func TestNoncesDropExpiredAndOldestHalf(t *testing.T) {
	now := uint64(1_000_000)

	expired := &Nonces{}
	expired.seen = map[string]uint64{}
	for index := 0; index < maxNonces; index++ {
		expired.seen[fmt.Sprintf("old-%d", index)] = now - MaxSkewMS - 1
	}
	if !expired.FirstUse("fresh", now, now) {
		t.Errorf("a fresh nonce was refused when the table was full")
	}
	if len(expired.seen) != 1 {
		t.Errorf("expired entries survived: %d left", len(expired.seen))
	}

	within := &Nonces{}
	within.seen = map[string]uint64{}
	for index := 0; index < maxNonces/2; index++ {
		within.seen[fmt.Sprintf("older-%d", index)] = now - 1
		within.seen[fmt.Sprintf("newer-%d", index)] = now
	}
	if !within.FirstUse("fresh", now, now) {
		t.Errorf("a fresh nonce was refused when the table was full")
	}
	if len(within.seen) != 1 {
		t.Errorf("the oldest half survived: %d left", len(within.seen))
	}
	if !within.FirstUse("newer-0", now, now) {
		t.Errorf("a dropped nonce was still remembered")
	}
}
