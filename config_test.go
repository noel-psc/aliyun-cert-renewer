package main

import (
	"strings"
	"testing"

	"github.com/aliyun/fc-runtime-go-sdk/fccontext"
)

const fixtureConfig = `{
 "account":{"bucket":"account-store","region":"cn-shanghai"},
 "state":{"bucket":"state-store","region":"cn-hangzhou"},
 "certificates":[
 {"name":"files","domain":"*.files.example.org","zone":"one.example.org","mode":"oss","targets":[
 {"host":"a.files.example.org","region":"cn-shanghai","bucket":"one-bucket"},
 {"host":"b.files.example.org","region":"ap-southeast-1","bucket":"two-bucket"}]},
 {"name":"cdn","domain":"cdn.example.com","zone":"two.example.org","rr":"edge","mode":"notify","targets":[{"host":"cdn.example.com"}]}]}`

func TestTrustedSelection(t *testing.T) {
	t.Setenv("CERT_CONFIG", fixtureConfig)
	for _, e := range []event{{}, {Name: "files", Payload: "cdn"}, {Payload: `{"domain":"other.example.org"}`}, {Name: "cdn.example.com"}, {Name: "../files"}} {
		if _, _, err := selectCertificate(e, true); err == nil {
			t.Fatalf("untrusted selection: %+v", e)
		}
	}
	_, c, err := selectCertificate(event{Payload: "cdn"}, true)
	if err != nil || c.Zone != "two.example.org" || c.Domain != "cdn.example.com" || c.RR != "edge" || c.Mode != "notify" {
		t.Fatal(c, err)
	}
	_, c, err = selectCertificate(event{Name: "files"}, true)
	if err != nil || c.Targets[1].Region != "ap-southeast-1" || c.RR != "@" {
		t.Fatal(c, err)
	}
	for _, p := range [][2]string{{"state-store", "account-store"}, {"one-bucket", "account-store"}, {"files\",\"domain", "cdn\",\"domain"}, {"a.files.example.org", "files.example.org"}, {"a.files.example.org", "b.files.example.org"}, {"a.files.example.org", "*.files.example.org"}, {"a.files.example.org", "a.b.files.example.org"}, {"one.example.org", "..bad.zone"}, {"\"mode\":\"oss\"", "\"mode\":\"other\""}, {"\"mode\":\"oss\"", "\"mode\":\"oss\",\"privateKey\":\"invalid\""}} {
		t.Setenv("CERT_CONFIG", strings.Replace(fixtureConfig, p[0], p[1], 1))
		if _, _, err := selectCertificate(event{Name: "files"}, true); err == nil {
			t.Fatalf("accepted %q", p)
		}
	}
}

func TestRoleNeedsCompleteTemporaryCredentials(t *testing.T) {
	for _, c := range []fccontext.Credentials{{AccessKeyId: "test", AccessKeySecret: "test"}, {SecurityToken: "test"}, {AccessKeyId: "test", SecurityToken: "test"}} {
		ctx := fccontext.NewContext(t.Context(), &fccontext.FcContext{Credentials: c})
		if _, err := role(ctx); err == nil {
			t.Fatal("accepted incomplete role")
		}
	}
}

func TestResourceAssignment(t *testing.T) {
	t.Setenv("CERT_MODE", "auto")
	t.Setenv("CAS_CONTACT_ID", "8")
	for _, ids := range []string{"1,2", "1,1,3", "1,,3", "1,2,3"} {
		t.Setenv("CAS_RESOURCE_IDS", ids)
		cert := certificate{Targets: make([]target, 3)}
		err := cert.configureMode(true)
		if (err == nil) != (ids == "1,2,3") || err == nil && cert.Targets[2].ResourceID != "3" {
			t.Fatal(ids, err)
		}
	}
}
