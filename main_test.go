package main

import (
	"errors"
	"strings"
	"testing"

	dns "github.com/alibabacloud-go/alidns-20150109/v4/client"
)

type zoneTest struct {
	t                   *testing.T
	deleted             bool
	failAdd, failDelete bool
}

func (z *zoneTest) AddDomainRecord(r *dns.AddDomainRecordRequest) (*dns.AddDomainRecordResponse, error) {
	if *r.DomainName != "validate.example.org" || *r.RR != "files" || *r.Type != "TXT" || *r.Value != "test" {
		z.t.Fatal("wrong record")
	}
	if z.failAdd {
		return nil, errors.New("private diagnostics")
	}
	return &dns.AddDomainRecordResponse{Body: &dns.AddDomainRecordResponseBody{RecordId: new("owned")}}, nil
}
func (z *zoneTest) DeleteDomainRecord(r *dns.DeleteDomainRecordRequest) (*dns.DeleteDomainRecordResponse, error) {
	if *r.RecordId != "owned" || z.deleted {
		z.t.Fatal("wrong record deleted")
	}
	z.deleted = true
	if z.failDelete {
		return nil, errors.New("private diagnostics")
	}
	return &dns.DeleteDomainRecordResponse{}, nil
}
func TestTXT(t *testing.T) {
	for _, step := range []string{"success", "add", "validation", "cleanup"} {
		t.Run(step, func(t *testing.T) {
			z := &zoneTest{t: t, failAdd: step == "add", failDelete: step == "cleanup"}
			called := false
			err := withTXT(z, certificate{Zone: "validate.example.org", RR: "files"}, "test", func() error {
				called = true
				if step == "validation" {
					return errors.New("timeout")
				}
				return nil
			})
			if (err == nil) != (step == "success") || called == z.failAdd || z.deleted != called || err != nil && strings.Contains(err.Error(), "private diagnostics") {
				t.Fatal(step, err)
			}
		})
	}
}
