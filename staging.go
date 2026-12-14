//go:build !production

package main

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/aliyun/fc-runtime-go-sdk/fc"
)

const directory = "https://acme-staging-v02.api.letsencrypt.org/directory"
const accountKey = "acme/staging.der"

func main() { fc.Start(handle) }

func handle(ctx context.Context, raw json.RawMessage) (string, error) {
	var e event
	if decode(string(raw), &e) != nil || !e.Agree || e.Payload != "" || e.TriggerName != "" || e.TriggerTime != "" {
		return "", errors.New("请手动调用并同意 Let's Encrypt 测试签发条款")
	}
	f, err := role(ctx)
	if err != nil {
		return "", err
	}
	c, cert, err := selectCertificate(e, false)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 14*time.Minute)
	defer cancel()
	if err = issue(ctx, f, c.Account, cert, nil); err != nil {
		return "", err
	}
	return "staging-ok: " + cert.Domain + "; TXT removed; not deployed", nil
}
