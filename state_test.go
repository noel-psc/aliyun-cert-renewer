//go:build production

package main

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestLegacyState(t *testing.T) {
	old := `{"ID":123,"Fingerprint":"` + strings.Repeat("a", 64) + `","Expires":"2027-03-14T02:48:21Z","RenewAt":"2027-02-12T02:48:21Z","Attempt":"2026-12-14T02:48:21Z","Submitted":"2026-12-15T02:48:21Z","Job":99,"Attempts":2}`
	data := old
	o := object{localOSS("cn-shanghai", func(r *http.Request) *http.Response {
		if r.Method != "GET" {
			t.Fatal("unexpected write")
		}
		if data == "" {
			return response(404, "<Error><Code>NoSuchKey</Code></Error>")
		}
		return response(200, data)
	}), "new-state-store", "cert-renewal/files.json"}
	cert := certificate{Domain: "*.example.org", Mode: "notify", LegacyID: 123}
	s, err := load(t.Context(), o, cert)
	if err != nil || s.ID != 123 || s.progress("a.example.org").Job != 99 || s.progress("b.example.org").Attempts != 2 || s.issuance(time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)) != "current" {
		t.Fatal(err, s)
	}
	cert.LegacyID = 456
	if _, err = load(t.Context(), o, cert); err == nil {
		t.Fatal("accepted mismatched legacy ID")
	}
	cert.LegacyID = 123
	for _, data = range []string{"", `{}`, strings.Replace(old, "\"ID\"", `"Domain":"other.example.com","ID"`, 1), strings.Replace(old, strings.Repeat("a", 64), strings.Repeat("z", 64), 1)} {
		if _, err = load(t.Context(), o, cert); err == nil {
			t.Fatal("accepted invalid state")
		}
	}
	data = ""
	cert.LegacyID = 0
	if _, err = load(t.Context(), o, cert); err == nil {
		t.Fatal("notify issued without state")
	}
	cert.Mode = "bootstrap"
	if s, err := load(t.Context(), o, cert); err != nil || s.ID != 0 || s.Domain != cert.Domain {
		t.Fatal(err, s)
	}
}
