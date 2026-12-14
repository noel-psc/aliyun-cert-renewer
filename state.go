//go:build production

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
)

// Unversioned objects have a single shared CAS deployment. Keep those fields
// until each inherited job has been reconciled or the certificate is renewed.
type state struct {
	ID                                   int64
	Fingerprint                          string
	Expires, RenewAt, Attempt, Submitted time.Time
	Job                                  int64
	Attempts                             int
	Domain                               string                `json:",omitempty"`
	PreviousID                           int64                 `json:",omitempty"`
	RotationAttemptID                    int64                 `json:",omitempty"`
	Targets                              map[string]deployment `json:",omitempty"`
}

type deployment struct {
	Job          int64
	Attempts     int
	Submitted    time.Time
	StartPending bool   `json:",omitempty"`
	Bound        string `json:",omitempty"`
}

func load(ctx context.Context, o object, cert certificate) (state, error) {
	b, err := o.read(ctx, 1024*1024)
	if err != nil {
		return state{}, errors.New("无法读取续期状态")
	}
	if b == nil {
		if cert.LegacyID != 0 || cert.Mode != "bootstrap" {
			return state{}, errors.New("缺少首次绑定状态，禁止自动签发")
		}
		return state{Domain: cert.Domain}, nil
	}
	var s state
	if json.Unmarshal(b, &s) != nil || s.Attempt.IsZero() || s.ID < 0 || s.PreviousID < 0 || s.Attempts < 0 || s.Job < 0 {
		return state{}, errors.New("续期状态无效，已停止")
	}
	if s.ID > 0 {
		_, err := hex.DecodeString(s.Fingerprint)
		if err != nil || len(s.Fingerprint) != 64 || s.RenewAt.IsZero() || !s.RenewAt.Before(s.Expires) {
			return state{}, errors.New("续期指纹或时间无效")
		}
	}
	if s.Domain == "" {
		if cert.LegacyID == 0 || s.ID != cert.LegacyID {
			return state{}, errors.New("旧状态需用 legacyId 核对现有 CAS 编号")
		}
		s.Domain = cert.Domain
	} else if s.Domain != cert.Domain {
		return state{}, errors.New("状态域名和配置不符，禁止复用证书名")
	}
	for _, d := range s.Targets {
		if d.Job < 0 || d.Attempts < 0 || d.StartPending && d.Job == 0 || d.Bound != "" && !identifier.MatchString(d.Bound) {
			return state{}, errors.New("目标部署状态无效")
		}
	}
	return s, nil
}

func (s state) persist(ctx context.Context, o object) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	_, err = o.client.PutObject(ctx, &oss.PutObjectRequest{Bucket: &o.bucket, Key: &o.key, Body: bytes.NewReader(b), ServerSideEncryption: new("AES256")})
	if err != nil {
		return errors.New("无法保存续期状态，请核对 CAS 和状态文件后再运行")
	}
	return nil
}

func (s state) issuance(now time.Time) string {
	if s.ID != 0 && now.Before(s.RenewAt) {
		return "current"
	}
	if now.Before(s.Attempt.Add(36 * time.Hour)) {
		return "cooldown"
	}
	return "issue"
}

func (s state) progress(host string) deployment {
	if d, ok := s.Targets[host]; ok {
		return d
	}
	return deployment{Job: s.Job, Attempts: s.Attempts, Submitted: s.Submitted}
}

func (s *state) store(host string, d deployment) {
	if s.Targets == nil {
		s.Targets = make(map[string]deployment)
	}
	s.Targets[host] = d
}
