package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestPairingLinkIsOneTimeAndSetsSession(t *testing.T) {
	pairing := &pairingState{}
	if err := pairing.issue(time.Minute); err != nil {
		t.Fatalf("issue pairing: %v", err)
	}
	handler := localHandler(pairing)
	link, err := url.Parse(pairing.link("pair-test", "tunnel.test"))
	if err != nil {
		t.Fatalf("parse pairing link: %v", err)
	}

	first := httptest.NewRecorder()
	handler.ServeHTTP(first, httptest.NewRequest(http.MethodGet, link.RequestURI(), nil))
	if first.Code != http.StatusSeeOther {
		t.Fatalf("first pairing status = %d, want %d: %s", first.Code, http.StatusSeeOther, first.Body.String())
	}
	cookies := first.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "pair_session" || !cookies[0].HttpOnly || !cookies[0].Secure {
		t.Fatalf("pairing cookies = %+v", cookies)
	}

	second := httptest.NewRecorder()
	handler.ServeHTTP(second, httptest.NewRequest(http.MethodGet, link.RequestURI(), nil))
	if second.Code != http.StatusUnauthorized {
		t.Fatalf("second pairing status = %d, want %d", second.Code, http.StatusUnauthorized)
	}

	request := httptest.NewRequest(http.MethodGet, "/api/session", nil)
	request.AddCookie(cookies[0])
	paired := httptest.NewRecorder()
	handler.ServeHTTP(paired, request)
	if paired.Code != http.StatusOK {
		t.Fatalf("paired session status = %d: %s", paired.Code, paired.Body.String())
	}
}
