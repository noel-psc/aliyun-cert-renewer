//go:build production

package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	cas "github.com/alibabacloud-go/cas-20200407/v2/client"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
)

type reconciler struct {
	api        *cas.Client
	client     func(string) *oss.Client
	probe      func(context.Context, string) (string, error)
	save       func() error
	retryAfter int
}

// A state write failure stops the invocation; remote failures only affect the
// matching target. Retry nothing until the next scheduled reconciliation.
type run struct {
	reconciler
	cert              certificate
	s                 *state
	now               time.Time
	desired, previous string
	writeErr          error
}

func (r reconciler) reconcile(ctx context.Context, cert certificate, s *state, now time.Time) (string, error) {
	job := run{reconciler: r, cert: cert, s: s, now: now}
	if cert.Mode == "oss" {
		var err error
		job.desired, err = certificateIdentifier(r.api, s.ID, cert.Domain)
		if err != nil {
			return "", err
		}
	}
	var pending []string
	var failures error
	for _, t := range cert.Targets {
		verified, err := job.check(ctx, t)
		if job.writeErr != nil {
			return "", job.writeErr
		}
		if err != nil {
			failures = errors.Join(failures, fmt.Errorf("%s: %w", t.Host, err))
		} else if !verified {
			pending = append(pending, t.Host)
		}
	}
	if failures != nil {
		return "", fmt.Errorf("证书 %d：%w", s.ID, failures)
	}
	status := "verified"
	if len(pending) > 0 {
		status = "pending"
		if cert.Mode == "bootstrap" {
			status = "manual-bind"
		}
	}
	msg := fmt.Sprintf("%s cert=%d expires=%s", status, s.ID, s.Expires.UTC().Format(time.RFC3339))
	if job.desired != "" {
		msg += " identifier=" + job.desired
	}
	if len(pending) > 0 {
		msg += " targets=" + strings.Join(pending, ",")
	}
	return msg, nil
}

func (j *run) record(host string, d deployment) error {
	j.s.store(host, d)
	j.writeErr = j.save()
	return j.writeErr
}

func (j *run) check(ctx context.Context, t target) (bool, error) {
	fp, err := j.probe(ctx, t.Host)
	if err != nil {
		return false, err
	}
	d := j.s.progress(t.Host)
	matched := fp == j.s.Fingerprint
	var current string
	if j.cert.Mode == "oss" {
		current, err = binding(ctx, j.client(t.Region), t)
		if err != nil {
			return false, err
		}
		if current != j.desired {
			expected, err := j.expected(t, d)
			if err != nil {
				return false, err
			}
			if current != expected || matched {
				return false, errors.New("原绑定与已确认的证书不符，禁止覆盖")
			}
		}
	}
	if matched || current != "" && current == j.desired {
		// A lost PutCname response may have applied. Never resubmit while
		// the control plane already has the intended identifier.
		if d.Bound != j.desired || d.StartPending && matched {
			d.Bound = j.desired
			d.StartPending = false
			if err = j.record(t.Host, d); err != nil {
				return false, err
			}
		}
		if !matched && j.now.Sub(d.Submitted) > time.Hour {
			return false, errors.New("OSS 绑定已更新，但公网 TLS 尚不匹配")
		}
		return matched, nil
	}
	switch j.cert.Mode {
	case "notify":
		return false, errors.New("请手动绑定并再次验证")
	case "bootstrap":
		return false, nil
	}
	return false, j.deploy(ctx, t, d, current)
}

func (j *run) expected(t target, d deployment) (string, error) {
	if d.Bound != "" {
		return d.Bound, nil
	}
	if j.s.PreviousID == 0 {
		return t.PreviousCertID, nil
	}
	if j.previous == "" {
		id, err := certificateIdentifier(j.api, j.s.PreviousID, j.cert.Domain)
		if err != nil {
			return "", err
		}
		j.previous = id
	}
	return j.previous, nil
}

func (j *run) deploy(ctx context.Context, t target, d deployment, current string) error {
	resume := j.cert.Mode == "auto" && d.StartPending
	if j.retryAfter != 0 {
		if j.cert.Mode != "oss" || d.Attempts != j.retryAfter || d.Submitted.IsZero() || d.Bound != current {
			return errors.New("绑定尝试次数或旧标识不匹配，未重试")
		}
	} else if !resume && j.now.Before(d.Submitted.Add(48*time.Hour)) {
		if j.now.Sub(d.Submitted) > time.Hour {
			return fmt.Errorf("部署超过一小时仍未验证，任务 %d", d.Job)
		}
		return nil
	}
	if j.retryAfter == 0 && d.Attempts >= 3 {
		return errors.New("部署三次仍未验证，请人工检查")
	}
	// Persist intent before side effects to avoid duplicate jobs after an
	// ambiguous API response or interrupted invocation.
	d.Attempts++
	d.Submitted = j.now
	if !resume {
		d.Job = 0
		d.StartPending = false
	}
	if err := j.record(t.Host, d); err != nil {
		return err
	}
	if j.cert.Mode == "oss" {
		if err := replaceBinding(ctx, j.client(t.Region), t, current, j.desired); err != nil {
			return err
		}
		d.Bound = j.desired
	} else {
		if !resume {
			result, err := j.api.CreateDeploymentJob(&cas.CreateDeploymentJobRequest{
				Name: new(fmt.Sprintf("acme-%d-%s-%d", j.s.ID, t.ResourceID, j.now.Unix())), JobType: new("user"),
				CertIds: new(strconv.FormatInt(j.s.ID, 10)), ResourceIds: &t.ResourceID, ContactIds: &j.cert.ContactID,
			})
			if err != nil || result == nil || result.Body == nil || result.Body.JobId == nil || *result.Body.JobId <= 0 {
				return errors.New("CAS 部署请求未确认，请检查任务记录与授权")
			}
			d.Job = *result.Body.JobId
			d.StartPending = true
			if err = j.record(t.Host, d); err != nil {
				return err
			}
		}
		if err := startDeployment(d.Job, j.api.UpdateDeploymentJobStatus); err != nil {
			return err
		}
		d.StartPending = false
	}
	return j.record(t.Host, d)
}
