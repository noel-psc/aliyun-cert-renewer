//go:build production

package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestProductionEventScope(t *testing.T) {
	t.Setenv("ACME_ACCEPT_TERMS", "yes")
	t.Setenv("CERT_CONFIG", strings.Replace(fixtureConfig, `"mode":"notify"`, `"mode":"bootstrap"`, 1))
	for _, raw := range []string{`{"certificate":"files","domain":"example.org"}`, `{"certificate":"files","mode":"bootstrap"}`, `{"certificate":"files","payload":"cdn"}`, `{"triggerName":"timer","payload":"cdn"}`, `{"certificate":"cdn","agreeStagingTerms":true}`, ` null `} {
		if _, err := renew(t.Context(), []byte(raw)); err == nil || strings.Contains(err.Error(), "FC") {
			t.Fatalf("unexpected production invocation: %s: %v", raw, err)
		}
	}
	t.Setenv("DEBUG", "dara")
	if _, err := renew(t.Context(), []byte(`{"triggerName":"timer","payload":"files"}`)); err == nil || !strings.Contains(err.Error(), "调试") {
		t.Fatal("unsafe SDK diagnostics allowed", err)
	}
}

func TestStateWriteFailureBlocksAllDeployment(t *testing.T) {
	cert := certificate{Mode: "auto", Targets: []target{{Host: "one.example.org"}, {Host: "two.example.org"}}}
	s := state{ID: 44, Fingerprint: "new"}
	probes := 0
	denied := errors.New("denied")
	r := reconciler{probe: func(context.Context, string) (string, error) {
		probes++
		return "old", nil
	}, save: func() error { return denied }}
	if _, err := r.reconcile(t.Context(), cert, &s, time.Now()); !errors.Is(err, denied) || probes != 1 {
		t.Fatal("continued without durable intent", err, probes)
	}
}

func TestIsolatedDeploymentLimits(t *testing.T) {
	now := time.Now()
	cert := certificate{Mode: "auto", Targets: []target{{Host: "one.example.org"}, {Host: "two.example.org"}}}
	s := state{ID: 44, Fingerprint: "new"}
	s.store("one.example.org", deployment{Attempts: 3, Submitted: now.Add(-49 * time.Hour)})
	s.store("two.example.org", deployment{Attempts: 1, Submitted: now.Add(-10 * time.Minute)})
	r := reconciler{probe: func(context.Context, string) (string, error) { return "old", nil }}
	if _, err := r.reconcile(t.Context(), cert, &s, now); err == nil || !strings.Contains(err.Error(), "one.example.org") || strings.Contains(err.Error(), "two.example.org") {
		t.Fatal("attempt budgets not isolated", err)
	}
}
