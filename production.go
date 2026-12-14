//go:build production

package main

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	cas "github.com/alibabacloud-go/cas-20200407/v2/client"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
	"github.com/aliyun/fc-runtime-go-sdk/fc"
)

const directory = "https://acme-v02.api.letsencrypt.org/directory"
const accountKey = "acme/production.der"

func main() { fc.Start(renew) }

func fingerprint(c *x509.Certificate) string { return fmt.Sprintf("%x", sha256.Sum256(c.Raw)) }

func probe(ctx context.Context, host string) (string, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second}, Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
	conn, err := d.DialContext(ctx, "tcp", host+":443")
	if err != nil {
		var invalid *tls.CertificateVerificationError
		if errors.As(err, &invalid) {
			return "", nil
		}
		return "", fmt.Errorf("%s 连接失败，未部署", host)
	}
	defer conn.Close()
	return fingerprint(conn.(*tls.Conn).ConnectionState().PeerCertificates[0]), nil
}

func upload(api *cas.Client, certConfig certificate, s *state, chain [][]byte, key *rsa.PrivateKey) error {
	pool := x509.NewCertPool()
	var cert bytes.Buffer
	var leaf *x509.Certificate
	for i, der := range chain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		if i == 0 {
			leaf = c
		} else {
			pool.AddCert(c)
		}
		pem.Encode(&cert, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: certConfig.Targets[0].Host, Intermediates: pool}); err != nil {
		return errors.New("正式证书链验证失败")
	}
	fp := fingerprint(leaf)
	private := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	defer clear(private)
	r, err := api.UploadUserCertificate(&cas.UploadUserCertificateRequest{Name: new("acme-" + fp[:24]), Key: new(string(private)), Cert: new(cert.String())})
	if err != nil || r == nil || r.Body == nil || r.Body.CertId == nil || *r.Body.CertId <= 0 {
		return errors.New("CAS 上传失败，请检查证书列表和上传权限")
	}
	next := state{ID: *r.Body.CertId, Fingerprint: fp, Expires: leaf.NotAfter, RenewAt: leaf.NotAfter.Add(-leaf.NotAfter.Sub(leaf.NotBefore) / 3), Attempt: s.Attempt, Domain: certConfig.Domain, PreviousID: s.ID}
	for _, t := range certConfig.Targets {
		if bound := s.Targets[t.Host].Bound; bound != "" {
			next.store(t.Host, deployment{Bound: bound})
		}
	}
	*s = next
	return nil
}

func startDeployment(id int64, update func(*cas.UpdateDeploymentJobStatusRequest) (*cas.UpdateDeploymentJobStatusResponse, error)) error {
	res, err := update(&cas.UpdateDeploymentJobStatusRequest{JobId: &id, Status: new("pending")})
	if err != nil || res == nil || res.Body == nil || res.Body.RequestId == nil || *res.Body.RequestId == "" {
		return fmt.Errorf("CAS 任务 %d 未确认进入待执行状态，请检查任务记录和状态更新权限", id)
	}
	return nil
}

func renew(ctx context.Context, raw json.RawMessage) (string, error) {
	if os.Getenv("ACME_ACCEPT_TERMS") != "yes" {
		return "", errors.New("未设置签发模式或未同意正式条款")
	}
	var e event
	if decode(string(raw), &e) != nil || e.Agree || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", errors.New("事件只能选择已登记的证书")
	}
	c, cert, err := selectCertificate(e, true)
	if err != nil {
		return "", err
	}
	if cert.Mode == "bootstrap" && (e.Payload != "" || e.TriggerName != "" || e.TriggerTime != "") {
		return "", errors.New("首次签发须手动调用")
	}
	f, err := role(ctx)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 14*time.Minute)
	defer cancel()
	o := object{bucketClient(f, c.State.Region), c.State.Bucket, "cert-renewal/" + cert.Name + ".json"}
	s, err := load(ctx, o, cert)
	if err != nil {
		return "", err
	}
	api, err := cas.NewClient(clientConfig(f, "cas.aliyuncs.com"))
	if err != nil {
		return "", errors.New("CAS 初始化失败")
	}
	save := func() error { return s.persist(ctx, o) }
	switch s.issuance(time.Now()) {
	case "cooldown":
		return "", errors.New("签发冷却中，请检查上次失败")
	case "issue":
		if cert.Mode != "bootstrap" && s.ID == 0 {
			return "", errors.New("缺少首次绑定状态，禁止自动签发")
		}
		s.Attempt = time.Now()
		if err = save(); err != nil {
			return "", err
		}
		err = issue(ctx, f, c.Account, cert, func(chain [][]byte, key *rsa.PrivateKey) error { return upload(api, cert, &s, chain, key) })
		if err != nil {
			return "", err
		}
		if err = save(); err != nil {
			return "", err
		}
	}
	clients := map[string]*oss.Client{}
	r := reconciler{api: api, probe: probe, save: save, client: func(region string) *oss.Client {
		if clients[region] == nil {
			clients[region] = bucketClient(f, region)
		}
		return clients[region]
	}}
	return r.reconcile(ctx, cert, &s, time.Now())
}
