//go:build production

package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	cas "github.com/alibabacloud-go/cas-20200407/v2/client"
)

func TestRenewalDecision(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		s    state
		want string
	}{
		{state{}, "issue"}, {state{ID: 1, RenewAt: now.Add(time.Hour)}, "current"}, {state{Attempt: now}, "cooldown"}, {state{ID: 1, RenewAt: now}, "issue"}, {state{ID: 2, RenewAt: now, Attempt: now.Add(-35 * time.Hour)}, "cooldown"}, {state{Attempt: now.Add(-36 * time.Hour)}, "issue"},
	} {
		if got := tc.s.issuance(now); got != tc.want {
			t.Errorf("got %s want %s", got, tc.want)
		}
	}
}

func TestNotifyUntilBothBound(t *testing.T) {
	s := state{ID: 123, Fingerprint: "new"}
	cert := certificate{Targets: []target{{Host: "a.example.org"}, {Host: "b.example.org"}}, Mode: "notify"}
	fingerprints := map[string]string{"a.example.org": "new", "b.example.org": "old"}
	r := reconciler{probe: func(_ context.Context, host string) (string, error) { return fingerprints[host], nil }}
	if _, err := r.reconcile(t.Context(), cert, &s, time.Now()); err == nil || !strings.Contains(err.Error(), "123") || !strings.Contains(err.Error(), "b.example.org") || strings.Contains(err.Error(), "a.example.org") {
		t.Fatal(err)
	}
	cert.Mode = "bootstrap"
	if msg, err := r.reconcile(t.Context(), cert, &s, time.Now()); err != nil || !strings.HasPrefix(msg, "manual-bind ") {
		t.Fatal(msg, err)
	}
	cert.Mode = "notify"
	fingerprints["b.example.org"] = "new"
	if msg, err := r.reconcile(t.Context(), cert, &s, time.Now()); err != nil || !strings.HasPrefix(msg, "verified ") {
		t.Fatal(msg, err)
	}
}

func TestStartDeployment(t *testing.T) {
	for _, tc := range []struct {
		response *cas.UpdateDeploymentJobStatusResponse
		err      error
	}{
		{nil, errors.New("denied")}, {nil, nil}, {&cas.UpdateDeploymentJobStatusResponse{}, nil},
		{&cas.UpdateDeploymentJobStatusResponse{Body: &cas.UpdateDeploymentJobStatusResponseBody{RequestId: new("accepted")}}, nil},
	} {
		err := startDeployment(42, func(r *cas.UpdateDeploymentJobStatusRequest) (*cas.UpdateDeploymentJobStatusResponse, error) {
			if *r.JobId != 42 || *r.Status != "pending" {
				t.Fatal(r)
			}
			return tc.response, tc.err
		})
		if (err == nil) != (tc.response != nil && tc.response.Body != nil) {
			t.Fatalf("错误的启动结果：%v", err)
		}
	}
}

func TestProductionRequiresConsent(t *testing.T) {
	t.Setenv("CERT_MODE", "bootstrap")
	t.Setenv("ACME_ACCEPT_TERMS", "")
	if _, err := renew(t.Context(), nil); err == nil || err.Error() != "未设置签发模式或未同意正式条款" {
		t.Fatal(err)
	}
}
