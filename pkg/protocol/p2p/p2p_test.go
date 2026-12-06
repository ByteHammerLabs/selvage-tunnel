package p2p

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestCodeGenerationAndValidation(t *testing.T) {
	first, err := NewCode()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	second, err := NewCode()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	if len(first) != CodeLength {
		t.Fatalf("code length = %d, want %d", len(first), CodeLength)
	}
	if first == second {
		t.Fatalf("two generated codes are equal: %q", first)
	}
	if !ValidCode(first) {
		t.Fatalf("generated code is invalid: %q", first)
	}
	for _, code := range []string{
		"",
		"short",
		strings.ToUpper(first),
		strings.Repeat("i", CodeLength),
		strings.Repeat("0", CodeLength-1) + "!",
		strings.Repeat("0", CodeLength+1),
	} {
		if ValidCode(code) {
			t.Fatalf("code %q was accepted", code)
		}
	}
}

func TestPeerID(t *testing.T) {
	first, err := NewPeerID()
	if err != nil {
		t.Fatalf("new peer id: %v", err)
	}
	second, err := NewPeerID()
	if err != nil {
		t.Fatalf("new peer id: %v", err)
	}
	if len(first) != 16 || first == second {
		t.Fatalf("peer ids = %q / %q", first, second)
	}
	for _, character := range first {
		if !strings.ContainsRune("0123456789abcdef", character) {
			t.Fatalf("peer id %q is not lowercase hex", first)
		}
	}
}

func TestCommonTransports(t *testing.T) {
	got := CommonTransports(
		[]string{"ice-quic", "", "future", "ice-quic", "other"},
		[]string{"other", "ice-quic", "other"},
	)
	want := []string{"ice-quic", "other"}
	if len(got) != len(want) {
		t.Fatalf("common = %v, want %v", got, want)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("common = %v, want %v", got, want)
		}
	}
	if got := CommonTransports([]string{"ice-quic"}, []string{"other"}); len(got) != 0 {
		t.Fatalf("disjoint common = %v", got)
	}
	creator := make([]string, MaxTransports+4)
	for index := range creator {
		creator[index] = "t" + string(rune('a'+index))
	}
	if got := CommonTransports(creator, creator); len(got) != MaxTransports {
		t.Fatalf("capped common length = %d, want %d", len(got), MaxTransports)
	}
}

func TestRoleValid(t *testing.T) {
	for _, role := range []string{RoleCreator, RoleJoiner} {
		if !RoleValid(role) {
			t.Fatalf("role %q rejected", role)
		}
	}
	for _, role := range []string{"", "host", "CREATOR"} {
		if RoleValid(role) {
			t.Fatalf("role %q accepted", role)
		}
	}
}

func TestMessageJSON(t *testing.T) {
	raw, err := json.Marshal(Join{
		Type:       TypeJoin,
		Role:       RoleCreator,
		Transports: []string{"ice-quic"},
		Client:     Client{Version: "test"},
	})
	if err != nil {
		t.Fatalf("marshal join: %v", err)
	}
	var join Join
	withUnknown := append([]byte(nil), raw[:len(raw)-1]...)
	withUnknown = append(withUnknown, []byte(`,"unknown":true}`)...)
	if err := json.Unmarshal(withUnknown, &join); err != nil {
		t.Fatalf("unmarshal join with unknown field: %v", err)
	}
	if join.Role != RoleCreator || len(join.Transports) != 1 || join.Client.Version != "test" {
		t.Fatalf("join = %+v", join)
	}

	joined, err := json.Marshal(Joined{Type: TypeJoined, Peer: "peer", Role: RoleJoiner, Transports: []string{"ice-quic"}})
	if err != nil {
		t.Fatalf("marshal joined: %v", err)
	}
	var envelope Envelope
	if err := json.Unmarshal(joined, &envelope); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if envelope.Type != TypeJoined {
		t.Fatalf("envelope type = %q", envelope.Type)
	}

	relay, err := json.Marshal(Relay{Type: TypeRelay, Endpoint: "/api/peer/x/relay", Token: "token"})
	if err != nil {
		t.Fatalf("marshal relay: %v", err)
	}
	var decodedRelay Relay
	if err := json.Unmarshal(relay, &decodedRelay); err != nil {
		t.Fatalf("unmarshal relay: %v", err)
	}
	if decodedRelay.Endpoint != "/api/peer/x/relay" || decodedRelay.Token != "token" {
		t.Fatalf("relay = %+v", decodedRelay)
	}

	for _, message := range []any{
		PeerError{Type: TypePeerError, Code: CodeRoomFull, Message: "full"},
		Close{Type: TypeClose, Reason: "bye"},
	} {
		if _, err := json.Marshal(message); err != nil {
			t.Fatalf("marshal %T: %v", message, err)
		}
	}
}

func TestSignalSealHidesOffer(t *testing.T) {
	code, err := NewCode()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	roomID, err := RoomID(code)
	if err != nil {
		t.Fatalf("room id: %v", err)
	}
	key := SignalKey(code, roomID)
	plaintext := []byte(`{"transport":"ice-quic","ufrag":"ufrag-secret","pwd":"pwd-secret","candidates":["192.0.2.10:5000"]}`)
	sealed, err := SealSignal(key, plaintext)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	for _, secret := range []string{"ufrag-secret", "pwd-secret", "192.0.2.10"} {
		if bytes.Contains(sealed, []byte(secret)) {
			t.Fatalf("sealed payload leaked %q", secret)
		}
	}
	opened, err := OpenSignal(key, sealed)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(opened, plaintext) {
		t.Fatalf("opened payload = %q", opened)
	}
	wrong := SignalKey("00000000000000000000000000", roomID)
	if _, err := OpenSignal(wrong, sealed); err == nil {
		t.Fatal("a wrong signaling key decrypted the payload")
	}
}

func TestRoomIDIsStableAndHidden(t *testing.T) {
	code, err := NewCode()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	first, err := RoomID(code)
	if err != nil {
		t.Fatalf("room id: %v", err)
	}
	second, err := RoomID(code)
	if err != nil {
		t.Fatalf("room id: %v", err)
	}
	if first != second || first == code || !ValidCode(first) {
		t.Fatalf("room id = %q / %q (code %q)", first, second, code)
	}
}

func TestCodeV3SeparatesNameplateAndSecret(t *testing.T) {
	code, err := NewCodeV3()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	if len(code) != CodeV3Length {
		t.Fatalf("code length = %d, want %d", len(code), CodeV3Length)
	}
	nameplate, secret, err := ParseCodeV3(code)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !ValidNameplate(nameplate) || !ValidCode(secret) {
		t.Fatalf("nameplate/secret = %q/%q", nameplate, secret)
	}
	if nameplate == secret || code == nameplate {
		t.Fatalf("nameplate/secret not separated: %q", code)
	}
	for _, bad := range []string{
		"short",
		nameplate,
		nameplate + "-short",
		nameplate + "-" + strings.Repeat("i", CodeLength),
		strings.ToUpper(code),
		strings.Repeat("0", CodeV3Length),
	} {
		if ValidCodeV3(bad) {
			t.Fatalf("invalid v3 code accepted: %q", bad)
		}
	}
}

func TestSignalSealV3UsesSeparateSecret(t *testing.T) {
	code, err := NewCodeV3()
	if err != nil {
		t.Fatalf("new code: %v", err)
	}
	nameplate, secret, err := ParseCodeV3(code)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	key := SignalKeyV3(secret, nameplate)
	plaintext := []byte(`{"ufrag":"ufrag-secret","pwd":"pwd-secret","candidates":["192.0.2.10:5000"]}`)
	sealed, err := SealSignal(key, plaintext)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	for _, value := range []string{"ufrag-secret", "pwd-secret", "192.0.2.10"} {
		if bytes.Contains(sealed, []byte(value)) {
			t.Fatalf("sealed payload leaked %q", value)
		}
	}
	opened, err := OpenSignal(key, sealed)
	if err != nil || !bytes.Equal(opened, plaintext) {
		t.Fatalf("open = %q, %v", opened, err)
	}
	wrong := SignalKeyV3(strings.Repeat("0", CodeLength), nameplate)
	if _, err := OpenSignal(wrong, sealed); err == nil {
		t.Fatal("wrong v3 secret decrypted the payload")
	}
}
