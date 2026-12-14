//go:build !production

package main

import (
	"strings"
	"testing"
)

func TestManualOnly(t *testing.T) {
	for _, raw := range []string{`{}`, `{"agreeStagingTerms":true,"triggerName":"timer"}`, `{"agreeStagingTerms":true,"domain":"example.com"}`} {
		if _, err := handle(t.Context(), []byte(raw)); err == nil || !strings.Contains(err.Error(), "手动") {
			t.Fatal(raw, err)
		}
	}
	if _, err := handle(t.Context(), []byte(`{"agreeStagingTerms":true}`)); err == nil || !strings.Contains(err.Error(), "FC") {
		t.Fatal(err)
	}
}
