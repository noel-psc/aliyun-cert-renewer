package main

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss/credentials"
)

type transport func(*http.Request) *http.Response

func (fn transport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp := fn(r)
	resp.Request = r
	return resp, nil
}
func (fn transport) Call(r *http.Request, _ *http.Transport) (*http.Response, error) {
	// The RPC SDK writes lowercase keys directly. Model the receiving HTTP server.
	headers := make(http.Header, len(r.Header))
	for k, v := range r.Header {
		headers[http.CanonicalHeaderKey(k)] = v
	}
	r.Header = headers
	return fn.RoundTrip(r)
}
func response(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/xml"}, "X-Oss-Request-Id": {"test"}}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
}
func localOSS(region string, fn transport) *oss.Client {
	return oss.NewClient(oss.LoadDefaultConfig().WithRegion(region).WithCredentialsProvider(credentials.NewStaticCredentialsProvider("test", "test", "temporary")).WithHttpClient(&http.Client{Transport: fn}).WithRetryMaxAttempts(1).WithLogLevel(oss.LogOff))
}

func TestReuseProtectedAccount(t *testing.T) {
	var data []byte
	writes := 0
	client := localOSS("cn-shanghai", func(r *http.Request) *http.Response {
		if r.URL.Path != "/"+accountKey || r.URL.Scheme != "https" || r.Header.Get("x-oss-security-token") != "temporary" {
			t.Fatal("incorrect account request")
		}
		if r.Method == "GET" {
			if data == nil {
				return response(404, "<Error><Code>NoSuchKey</Code></Error>")
			}
			return response(200, string(data))
		}
		if r.Method != "PUT" || r.Header.Get("x-oss-forbid-overwrite") != "true" || r.Header.Get("x-oss-server-side-encryption") != "AES256" || r.Header.Get("x-oss-object-acl") != "private" {
			t.Fatal("unsafe write")
		}
		writes++
		data, _ = io.ReadAll(r.Body)
		return response(200, "")
	})
	o := object{client, "account-store", accountKey}
	k, err := o.account(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	second, err := o.account(t.Context())
	if err != nil || !k.Equal(second) || writes != 1 {
		t.Fatal("account not reused", err)
	}
	for _, data = range [][]byte{[]byte("sensitive-diagnostic"), {}, bytes.Repeat([]byte{'a'}, 4100)} {
		if _, err = o.account(t.Context()); err == nil || writes != 1 || strings.Contains(err.Error(), "sensitive-diagnostic") {
			t.Fatal("invalid account overwritten or leaked")
		}
	}
}

func TestDeniedReadDoesNotRegisterNewAccount(t *testing.T) {
	o := object{localOSS("cn-shanghai", func(r *http.Request) *http.Response {
		if r.Method != "GET" {
			t.Fatal("account overwrite")
		}
		return response(403, "<Error><Code>AccessDenied</Code><Message>secret-marker</Message></Error>")
	}), "account-store", accountKey}
	if _, err := o.account(t.Context()); err == nil || strings.Contains(err.Error(), "secret-marker") {
		t.Fatal(err)
	}
}
