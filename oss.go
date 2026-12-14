//go:build production

package main

import (
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	cas "github.com/alibabacloud-go/cas-20200407/v2/client"
	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/client"
	"github.com/alibabacloud-go/tea/dara"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
)

// The pinned CAS SDK has no typed GetCertificateDetail method. Use its signed
// RPC transport for the metadata-only action; never request key material.
func certificateIdentifier(api *cas.Client, id int64, domain string) (string, error) {
	n := strconv.FormatInt(id, 10)
	r, err := api.CallApi(&openapi.Params{Action: new("GetCertificateDetail"), Version: new("2020-04-07"), Protocol: new("HTTPS"), Pathname: new("/"), Method: new("POST"), AuthType: new("AK"), Style: new("RPC"), ReqBodyType: new("formData"), BodyType: new("json")}, &openapi.OpenApiRequest{Query: map[string]*string{"CertificateId": &n}}, &dara.RuntimeOptions{})
	if err != nil {
		return "", errors.New("CAS 证书元数据查询失败")
	}
	var detail struct {
		CertificateId                             int64
		CertIdentifier, Domain, CertificateStatus string
	}
	if dara.Convert(r["body"], &detail) != nil || detail.CertificateId != id || !identifier.MatchString(detail.CertIdentifier) || !strings.HasPrefix(detail.CertIdentifier, n+"-") || detail.Domain != domain || detail.CertificateStatus == "revoked" {
		return "", errors.New("CAS 证书标识、域名或状态不符")
	}
	return detail.CertIdentifier, nil
}

func binding(ctx context.Context, o *oss.Client, t target) (string, error) {
	r, err := o.ListCname(ctx, &oss.ListCnameRequest{Bucket: &t.Bucket})
	if err != nil || r.Bucket == nil || *r.Bucket != t.Bucket {
		return "", errors.New("无法确认 OSS 域名列表")
	}
	var current string
	for _, entry := range r.Cnames {
		if entry.Domain == nil || *entry.Domain != t.Host {
			continue
		}
		c := entry.Certificate
		if current != "" || entry.IsWildCard != nil && *entry.IsWildCard || entry.Status == nil || *entry.Status != "Enabled" || c == nil || c.Status == nil || *c.Status != "Enabled" || c.CertId == nil || !identifier.MatchString(*c.CertId) {
			return "", errors.New("OSS 域名绑定异常，请人工核实")
		}
		current = *c.CertId
	}
	if current == "" {
		return "", errors.New("OSS 未绑定指定域名和旧证书，请先人工绑定")
	}
	return current, nil
}

var diagnosticField = regexp.MustCompile(`^[A-Za-z0-9_:.\-]{1,100}$`)

func safeField(value string) string {
	if diagnosticField.MatchString(value) {
		return value
	}
	return "-"
}

func replaceBinding(ctx context.Context, o *oss.Client, t target, previous, desired string) error {
	_, err := o.PutCname(ctx, &oss.PutCnameRequest{Bucket: &t.Bucket, BucketCnameConfiguration: &oss.BucketCnameConfiguration{Cname: &oss.Cname{Domain: &t.Host, CertificateConfiguration: &oss.CertificateConfiguration{CertId: &desired, PreviousCertId: &previous, Force: new(false)}}}})
	if err != nil {
		var service *oss.ServiceError
		if !errors.As(err, &service) {
			return fmt.Errorf("OSS PutCname 未收到有效响应 (%T)，先核对绑定", err)
		}
		var detail struct {
			Action    string `xml:"AccessDeniedDetail>AuthAction"`
			RequestID string `xml:"RequestId"`
			EC        string `xml:"EC"`
		}
		_ = xml.Unmarshal(service.Snapshot, &detail)
		return fmt.Errorf("OSS PutCname HTTP=%d Code=%s EC=%s Action=%s RequestId=%s", service.StatusCode, safeField(service.Code), safeField(cmp.Or(service.EC, detail.EC)), safeField(detail.Action), safeField(detail.RequestID))
	}
	return nil
}
