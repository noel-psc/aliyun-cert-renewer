package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/client"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss/credentials"
	"github.com/aliyun/fc-runtime-go-sdk/fccontext"
)

func role(ctx context.Context) (*fccontext.FcContext, error) {
	// The RPC SDK's debug tracer includes the signed URL and STS headers.
	if strings.Contains(","+os.Getenv("DEBUG")+",", ",dara,") || strings.Contains(os.Getenv("GODEBUG"), "http2debug=") {
		return nil, errors.New("请先禁用 HTTP 和 SDK 调试日志")
	}
	f, ok := fccontext.FromContext(ctx)
	if !ok || f.Credentials.SecurityToken == "" || f.Credentials.AccessKeyId == "" || f.Credentials.AccessKeySecret == "" {
		return nil, errors.New("缺少 FC 函数角色临时凭证")
	}
	return f, nil
}

func clientConfig(f *fccontext.FcContext, endpoint string) *openapi.Config {
	c := &f.Credentials
	return &openapi.Config{AccessKeyId: &c.AccessKeyId, AccessKeySecret: &c.AccessKeySecret, SecurityToken: &c.SecurityToken, Endpoint: &endpoint, ReadTimeout: new(15000), ConnectTimeout: new(5000)}
}

func bucketClient(f *fccontext.FcContext, region string) *oss.Client {
	c := f.Credentials
	return oss.NewClient(oss.LoadDefaultConfig().WithRegion(region).WithUseInternalEndpoint(region == f.Region).
		WithCredentialsProvider(credentials.NewStaticCredentialsProvider(c.AccessKeyId, c.AccessKeySecret, c.SecurityToken)).
		WithConnectTimeout(5 * time.Second).WithReadWriteTimeout(15 * time.Second).WithRetryMaxAttempts(1).WithLogLevel(oss.LogOff))
}

type object struct {
	client      *oss.Client
	bucket, key string
}

func (o object) read(ctx context.Context, limit int64) ([]byte, error) {
	r, err := o.client.GetObject(ctx, &oss.GetObjectRequest{Bucket: &o.bucket, Key: &o.key})
	if err != nil {
		var e *oss.ServiceError
		if errors.As(err, &e) && e.StatusCode == 404 && e.Code == "NoSuchKey" {
			return nil, nil
		}
		return nil, errors.New("无法读取证书管理对象")
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || len(b) == 0 || int64(len(b)) > limit {
		return nil, errors.New("证书管理对象为空、超限或不完整")
	}
	return b, nil
}

// The account key is never part of renewal state, function configuration, or logs.
func (o object) account(ctx context.Context) (*ecdsa.PrivateKey, error) {
	der, err := o.read(ctx, 4096)
	if err != nil {
		return nil, errors.New("无法读取 ACME 账户")
	}
	if der != nil {
		defer clear(der)
		key, err := x509.ParseECPrivateKey(der)
		if err != nil || key.Curve != elliptic.P256() {
			return nil, errors.New("ACME 账户损坏，禁止覆盖")
		}
		return key, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, errors.New("无法生成 ACME 账户")
	}
	der, err = x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, errors.New("无法编码 ACME 账户")
	}
	defer clear(der)
	_, err = o.client.PutObject(ctx, &oss.PutObjectRequest{Bucket: &o.bucket, Key: &o.key, Body: bytes.NewReader(der), ForbidOverwrite: new("true"), ServerSideEncryption: new("AES256"), Acl: oss.ObjectACLPrivate, CacheControl: new("no-store")})
	if err != nil {
		return nil, errors.New("无法安全保存 ACME 账户，请检查账户桶或并发写入")
	}
	return key, nil
}
