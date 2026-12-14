// Command aliyun-cert-renewer defaults to staging. Only a production build can deploy.
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	dns "github.com/alibabacloud-go/alidns-20150109/v4/client"
	"github.com/aliyun/fc-runtime-go-sdk/fccontext"
	"golang.org/x/crypto/acme"
)

type records interface {
	AddDomainRecord(*dns.AddDomainRecordRequest) (*dns.AddDomainRecordResponse, error)
	DeleteDomainRecord(*dns.DeleteDomainRecordRequest) (*dns.DeleteDomainRecordResponse, error)
}

func withTXT(d records, cert certificate, value string, validate func() error) (err error) {
	r, err := d.AddDomainRecord(&dns.AddDomainRecordRequest{DomainName: &cert.Zone, RR: &cert.RR, Type: new("TXT"), Value: &value, TTL: new(int64(600))})
	if err != nil || r == nil || r.Body == nil || r.Body.RecordId == nil || *r.Body.RecordId == "" {
		return errors.New("新增验证 TXT 失败，请检查函数角色、验证区及是否有残留记录")
	}
	defer func() {
		if _, e := d.DeleteDomainRecord(&dns.DeleteDomainRecordRequest{RecordId: r.Body.RecordId}); e != nil {
			err = errors.Join(err, errors.New("清理 TXT 失败，请检查独立验证区"))
		}
	}()
	return validate()
}

type acceptChain func([][]byte, *rsa.PrivateKey) error

func issue(ctx context.Context, f *fccontext.FcContext, accountStore location, cert certificate, save acceptChain) error {
	d, err := dns.NewClient(clientConfig(f, "alidns.aliyuncs.com"))
	if err != nil {
		return errors.New("初始化云解析失败")
	}
	store := object{bucketClient(f, accountStore.Region), accountStore.Bucket, accountKey}
	account, err := store.account(ctx)
	if err != nil {
		return err
	}
	return orderCertificate(ctx, d, &acme.Client{Key: account, DirectoryURL: directory}, cert, save)
}

func orderCertificate(ctx context.Context, d records, client *acme.Client, cert certificate, save acceptChain) error {
	if _, err := client.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return errors.New("CA 注册失败，请检查公网连接或签发限制")
	}
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(cert.Domain))
	if err != nil || len(order.AuthzURLs) != 1 {
		return errors.New("创建证书订单失败")
	}
	url := order.AuthzURLs[0]
	auth, err := client.GetAuthorization(ctx, url)
	if err != nil {
		return errors.New("读取验证要求失败")
	}
	if auth.Status == acme.StatusValid {
		return finalize(ctx, client, order.URI, cert, save)
	}
	challenge := "_acme-challenge." + strings.TrimPrefix(cert.Domain, "*.") + "."
	for _, ch := range auth.Challenges {
		if ch.Type != "dns-01" {
			continue
		}
		value, err := client.DNS01ChallengeRecord(ch.Token)
		if err != nil {
			return errors.New("生成验证值失败")
		}
		err = withTXT(d, cert, value, func() error {
			for {
				values, err := net.DefaultResolver.LookupTXT(ctx, challenge)
				if err == nil && slices.Contains(values, value) {
					break
				}
				select {
				case <-ctx.Done():
					return errors.New("等待 CNAME 委托的 TXT 生效超时")
				case <-time.After(10 * time.Second):
				}
			}
			if _, err := client.Accept(ctx, ch); err != nil {
				return errors.New("提交 DNS 验证失败")
			}
			if _, err := client.WaitAuthorization(ctx, url); err != nil {
				return errors.New("CA 未通过 DNS 验证")
			}
			return nil
		})
		if err != nil {
			return err
		}
		return finalize(ctx, client, order.URI, cert, save)
	}
	return errors.New("订单缺少 DNS 验证")
}

func finalize(ctx context.Context, c *acme.Client, uri string, cert certificate, save acceptChain) error {
	order, err := c.WaitOrder(ctx, uri)
	if err != nil {
		return errors.New("订单未就绪")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{cert.Domain}}, key)
	if err != nil {
		return err
	}
	chain, _, err := c.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil || len(chain) == 0 {
		return errors.New("证书签发失败")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil || !key.PublicKey.Equal(leaf.PublicKey) || !slices.Equal(leaf.DNSNames, []string{cert.Domain}) {
		return errors.New("证书域名或公钥不匹配")
	}
	for _, t := range cert.Targets {
		if leaf.VerifyHostname(t.Host) != nil {
			return errors.New("证书未覆盖所有部署目标")
		}
	}
	if save != nil {
		return save(chain, key)
	}
	return nil
}
