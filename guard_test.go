//go:build production

package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestManualRotationGuard(t *testing.T) {
	now := time.Now()
	cert := certificate{Name: "files", Mode: "oss", Targets: []target{{Host: "one"}, {Host: "two"}}}
	s := state{ID: 42, RenewAt: now.Add(time.Hour)}
	var e productionEvent
	if err := decode(`{"certificate":"files","rotateFrom":42}`, &e); err != nil {
		t.Fatal(err)
	}
	s.store("one", deployment{Bound: "42-cn-hangzhou"})
	if e.prepareRotation(cert, &s, now) == nil {
		t.Fatal("missing second binding")
	}
	s.store("two", deployment{Bound: "42-cn-hangzhou"})
	for _, bad := range []event{{Name: "files", TriggerName: "timer"}, {Payload: "files"}, {Name: "other"}, {}} {
		if (productionEvent{event: bad, Rotate: e.Rotate}).prepareRotation(cert, &s, now) == nil {
			t.Fatal("untrusted event")
		}
	}
	if err := e.prepareRotation(cert, &s, now); err != nil {
		t.Fatal(err)
	}
	if e.prepareRotation(cert, &s, now) == nil {
		t.Fatal("repeated order")
	}
	s.ID = 43
	s.RotationAttemptID = 0
	if e.prepareRotation(cert, &s, now) == nil {
		t.Fatal("stale certificate ID accepted")
	}
}

func TestBindingRetryScope(t *testing.T) {
	now := time.Now()
	cert := certificate{Name: "files", Mode: "oss"}
	s := state{ID: 22, RenewAt: now.Add(time.Hour)}
	var e productionEvent
	if decode(`{"certificate":"files","retryBinding":{"certId":22,"afterAttempt":1}}`, &e) != nil || !e.allowRetry(cert, s, now) || e.allowRetry(cert, s, s.RenewAt) {
		t.Fatal("retry window")
	}
	e.Retry.Attempt = 3
	if !e.allowRetry(cert, s, now) {
		t.Fatal("operator cannot recover after correcting RAM policy")
	}
	for _, raw := range []string{`{"certificate":"files","retryBinding":{"certId":21,"afterAttempt":1}}`, `{"certificate":"files","retryBinding":{"certId":22,"afterAttempt":0}}`, `{"certificate":"files","triggerName":"timer","retryBinding":{"certId":22,"afterAttempt":1}}`, `{"certificate":"files","rotateFrom":22,"retryBinding":{"certId":22,"afterAttempt":1}}`} {
		var bad productionEvent
		if decode(raw, &bad) == nil && bad.allowRetry(cert, s, now) {
			t.Fatal(raw)
		}
	}
}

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
