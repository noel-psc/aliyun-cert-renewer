//go:build production

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	cas "github.com/alibabacloud-go/cas-20200407/v2/client"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
	"github.com/aliyun/fc-runtime-go-sdk/fccontext"
)

func localCAS(t *testing.T, fn transport) *cas.Client {
	t.Helper()
	c := clientConfig(&fccontext.FcContext{Credentials: fccontext.Credentials{AccessKeyId: "test", AccessKeySecret: "test", SecurityToken: "temporary"}}, "cas.aliyuncs.com")
	c.HttpClient = fn
	api, err := cas.NewClient(c)
	if err != nil {
		t.Fatal(err)
	}
	return api
}

func detailCAS(t *testing.T) *cas.Client {
	return localCAS(t, func(r *http.Request) *http.Response {
		n := r.URL.Query().Get("CertificateId")
		if r.URL.Scheme != "https" || r.Header.Get("x-acs-action") != "GetCertificateDetail" || r.Header.Get("x-acs-security-token") != "temporary" || n != "22" && n != "11" {
			t.Fatal("unexpected metadata request")
		}
		return response(200, fmt.Sprintf(`{"CertificateId":%s,"CertIdentifier":"%s-cn-hangzhou","Domain":"*.files.example.org","CertificateStatus":"issued"}`, n, n))
	})
}

func TestRejectInvalidCASDetail(t *testing.T) {
	for _, raw := range []string{`{"CertificateId":11,"CertIdentifier":"22-cn-hangzhou","Domain":"*.files.example.org"}`, `{"CertificateId":22,"CertIdentifier":"21-cn-hangzhou","Domain":"*.files.example.org"}`, `{"CertificateId":22,"CertIdentifier":"22-cn-hangzhou","Domain":"*.other.example.org"}`, `{"CertificateId":22,"CertIdentifier":"22-cn-hangzhou","Domain":"*.files.example.org","CertificateStatus":"revoked"}`} {
		api := localCAS(t, func(r *http.Request) *http.Response { return response(200, raw) })
		if _, err := certificateIdentifier(api, 22, "*.files.example.org"); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}

func TestOSSRecoveryAndDrift(t *testing.T) {
	t.Setenv("CERT_CONFIG", fixtureConfig)
	_, cert, err := selectCertificate(event{Name: "files"}, true)
	if err != nil {
		t.Fatal(err)
	}
	const old = "11-cn-hangzhou"
	const desired = "22-cn-hangzhou"
	ids := []string{old, old}
	writes := [2]int{}
	served := map[string]string{}
	var snapshot []byte
	s := state{ID: 22, PreviousID: 11, Domain: cert.Domain, Fingerprint: "new"}
	r := reconciler{api: detailCAS(t), probe: func(_ context.Context, h string) (string, error) { return served[h], nil }, save: func() error { snapshot, err = json.Marshal(s); return err }}
	r.client = func(region string) *oss.Client {
		i := 0
		if region == "ap-southeast-1" {
			i = 1
		}
		target := cert.Targets[i]
		return localOSS(region, func(req *http.Request) *http.Response {
			if req.URL.Host != target.Bucket+".oss-"+target.Region+".aliyuncs.com" || req.URL.Scheme != "https" || !req.URL.Query().Has("cname") {
				t.Fatal("wrong bucket or region")
			}
			if req.Method == "GET" {
				return response(200, fmt.Sprintf(`<ListCnameResult><Bucket>%s</Bucket><Cname><Domain>unrelated.example.org</Domain></Cname><Cname><Domain>%s</Domain><Status>Enabled</Status><Certificate><Status>Enabled</Status><CertId>%s</CertId></Certificate></Cname></ListCnameResult>`, target.Bucket, target.Host, ids[i]))
			}
			data, _ := io.ReadAll(req.Body)
			want := `<BucketCnameConfiguration><Cname><Domain>` + target.Host + `</Domain><CertificateConfiguration><CertId>22-cn-hangzhou</CertId><PreviousCertId>11-cn-hangzhou</PreviousCertId><Force>false</Force></CertificateConfiguration></Cname></BucketCnameConfiguration>`
			if req.Method != "POST" || req.URL.Query().Get("comp") != "add" || !strings.HasSuffix(string(data), want) || strings.Contains(string(data), "PrivateKey") {
				t.Fatalf("incorrect guarded binding: %s", data)
			}
			writes[i]++
			if i == 0 && writes[i] == 1 {
				return response(403, "<Error><Code>AccessDenied</Code><Message>marker</Message><RequestId>ABC123</RequestId><EC>0003-00000001</EC><AccessDeniedDetail><AuthAction>oss:PutCname</AuthAction></AccessDeniedDetail></Error>")
			}
			ids[i] = desired
			return response(200, "")
		})
	}
	now := time.Now()
	s.store(cert.Targets[0].Host, deployment{Bound: old})
	if _, err := r.reconcile(t.Context(), cert, &s, now); err == nil || !strings.Contains(err.Error(), cert.Targets[0].Host) || !strings.Contains(err.Error(), "HTTP=403 Code=AccessDenied EC=0003-00000001 Action=oss:PutCname RequestId=ABC123") || strings.Contains(err.Error(), "marker") || writes != [2]int{1, 1} {
		t.Fatal(err, writes)
	}
	s = state{}
	if err = json.Unmarshal(snapshot, &s); err != nil {
		t.Fatal(err)
	}
	served[cert.Targets[1].Host] = "new"
	if msg, err := r.reconcile(t.Context(), cert, &s, now.Add(time.Minute)); err != nil || !strings.HasPrefix(msg, "pending") || writes != [2]int{1, 1} {
		t.Fatal(msg, err, writes)
	}
	d := s.progress(cert.Targets[0].Host)
	d.Attempts = 3
	s.store(cert.Targets[0].Host, d)
	if _, err := r.reconcile(t.Context(), cert, &s, now.Add(49*time.Hour)); err == nil || writes != [2]int{1, 1} {
		t.Fatal("automatic budget exceeded", err, writes)
	}
	r.retryAfter = 3
	ids[0] = "33-cn-hangzhou"
	if _, err := r.reconcile(t.Context(), cert, &s, now.Add(49*time.Hour)); err == nil || writes != [2]int{1, 1} {
		t.Fatal("unexpected change overwritten", err, writes)
	}
	ids[0] = old
	if msg, err := r.reconcile(t.Context(), cert, &s, now.Add(2*time.Minute)); err != nil || !strings.HasPrefix(msg, "pending") || writes != [2]int{2, 1} {
		t.Fatal(msg, err, writes)
	}
	ids[0] = old
	d = s.progress(cert.Targets[0].Host)
	if d.Attempts != 4 {
		t.Fatal("attempt not persisted", d.Attempts)
	}
	d.Bound = old
	s.store(cert.Targets[0].Host, d)
	if _, err := r.reconcile(t.Context(), cert, &s, now.Add(3*time.Minute)); err == nil || writes != [2]int{2, 1} {
		t.Fatal("retry replayed", err, writes)
	}
	ids[0] = desired
	r.retryAfter = 0
	served[cert.Targets[0].Host] = "new"
	if msg, err := r.reconcile(t.Context(), cert, &s, now.Add(51*time.Hour)); err != nil || !strings.HasPrefix(msg, "verified") || !strings.Contains(msg, desired) || writes != [2]int{2, 1} {
		t.Fatal(msg, err, writes)
	}
	ids[0] = old
	if _, err := r.reconcile(t.Context(), cert, &s, now.Add(52*time.Hour)); err == nil || writes != [2]int{2, 1} {
		t.Fatal("accepted rollback", err, writes)
	}
}

func TestCASIndependentStartRecovery(t *testing.T) {
	now := time.Now()
	s := state{ID: 123, Fingerprint: "new"}
	cert := certificate{Mode: "auto", ContactID: "1234", Targets: []target{{Host: "down.example.org", ResourceID: "9"}, {Host: "up.example.org", ResourceID: "10"}}}
	var created, started int
	api := localCAS(t, func(r *http.Request) *http.Response {
		switch r.Header.Get("x-acs-action") {
		case "CreateDeploymentJob":
			created++
			if r.URL.Query().Get("ResourceIds") != "10" || r.URL.Query().Get("CertIds") != "123" || r.URL.Query().Get("ContactIds") != "1234" {
				t.Fatal("wrong deployment scope")
			}
			return response(200, `{"JobId":90}`)
		case "UpdateDeploymentJobStatus":
			started++
			if r.URL.Query().Get("JobId") != "90" || r.URL.Query().Get("Status") != "pending" {
				t.Fatal("wrong job")
			}
			if started == 1 {
				return response(200, `{}`)
			}
			return response(200, `{"RequestId":"ok"}`)
		}
		t.Fatal("unexpected CAS request")
		return nil
	})
	connected := false
	r := reconciler{api: api, probe: func(_ context.Context, h string) (string, error) {
		if h == cert.Targets[0].Host {
			if !connected {
				return "", errors.New("offline")
			}
			return "new", nil
		}
		return "old", nil
	}, save: func() error { return nil }}
	if _, err := r.reconcile(t.Context(), cert, &s, now); err == nil || !strings.Contains(err.Error(), "offline") || !strings.Contains(err.Error(), "90") || created != 1 || started != 1 {
		t.Fatal(err, created, started)
	}
	connected = true
	if msg, err := r.reconcile(t.Context(), cert, &s, now.Add(time.Hour)); err != nil || !strings.HasPrefix(msg, "pending") || created != 1 || started != 2 {
		t.Fatal(msg, err, created, started)
	}
	if _, err := r.reconcile(t.Context(), cert, &s, now.Add(3*time.Hour)); err == nil || created != 1 || started != 2 {
		t.Fatal(err, created, started)
	}
}
