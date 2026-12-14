package main

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
)

type location struct {
	Bucket string `json:"bucket"`
	Region string `json:"region"`
}

type target struct {
	Host string `json:"host"`
	location
	ResourceID     string `json:"resourceId"`
	PreviousCertID string `json:"previousCertId"`
}

type certificate struct {
	Name      string   `json:"name"`
	Domain    string   `json:"domain"`
	Zone      string   `json:"zone"`
	RR        string   `json:"rr"`
	Mode      string   `json:"mode"`
	ContactID string   `json:"contactId"`
	LegacyID  int64    `json:"legacyId"`
	Targets   []target `json:"targets"`
}

type config struct {
	Account      location      `json:"account"`
	State        location      `json:"state"`
	Certificates []certificate `json:"certificates"`
}

type event struct {
	Name        string `json:"certificate"`
	Agree       bool   `json:"agreeStagingTerms"`
	TriggerName string `json:"triggerName"`
	TriggerTime string `json:"triggerTime"`
	Payload     string `json:"payload"`
}

var (
	label      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	number     = regexp.MustCompile(`^[1-9][0-9]*$`)
	identifier = regexp.MustCompile(`^[1-9][0-9]*-[a-z0-9]+(-[a-z0-9]+)+$`)
)

func validDomain(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return false
	}
	for part := range strings.SplitSeq(name, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}

func (l location) valid() bool {
	return len(l.Bucket) >= 3 && label.MatchString(l.Bucket) && label.MatchString(l.Region) && strings.Contains(l.Region, "-")
}

func decode(raw string, dest any) error {
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(dest) != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("JSON 格式或字段无效")
	}
	return nil
}

func selectCertificate(e event, production bool) (config, certificate, error) {
	var c config
	if decode(os.Getenv("CERT_CONFIG"), &c) != nil || !c.Account.valid() || len(c.Certificates) == 0 {
		return c, certificate{}, errors.New("请在 CERT_CONFIG 设置独立账户桶和证书清单")
	}
	if (production || c.State != (location{})) && !c.State.valid() {
		return c, certificate{}, errors.New("请配置续期状态桶和地域")
	}
	if c.Account.Bucket == c.State.Bucket && c.Account.Region != c.State.Region {
		return c, certificate{}, errors.New("同一桶的地域不一致")
	}
	if e.Name != "" && e.Payload != "" {
		return c, certificate{}, errors.New("每次只能指定一张证书")
	}
	name := e.Name + e.Payload
	if name == "" && len(c.Certificates) == 1 && e.TriggerName == "" && e.TriggerTime == "" {
		name = c.Certificates[0].Name
	}
	seenNames, seenHosts := map[string]bool{}, map[string]bool{}
	var selected certificate
	for _, cert := range c.Certificates {
		if !label.MatchString(cert.Name) || seenNames[cert.Name] || !validDomain(strings.TrimPrefix(cert.Domain, "*.")) || !validDomain(cert.Zone) || len(cert.Targets) == 0 || cert.LegacyID < 0 {
			return c, certificate{}, errors.New("证书名、域名、验证区或目标配置无效")
		}
		seenNames[cert.Name] = true
		if cert.RR == "" {
			cert.RR = "@"
		}
		if cert.RR != "@" && !validDomain(cert.RR+"."+cert.Zone) {
			return c, certificate{}, errors.New("验证区记录名无效")
		}
		coverage := x509.Certificate{DNSNames: []string{cert.Domain}}
		for _, t := range cert.Targets {
			invalidBucket := t.location != (location{}) && (!t.valid() || t.Bucket == c.Account.Bucket || t.Bucket == c.State.Bucket && t.Region != c.State.Region)
			if !validDomain(t.Host) || seenHosts[t.Host] || coverage.VerifyHostname(t.Host) != nil || invalidBucket || t.PreviousCertID != "" && !identifier.MatchString(t.PreviousCertID) {
				return c, certificate{}, fmt.Errorf("%s 的目标重复、域名未覆盖或桶和证书标识无效", cert.Name)
			}
			seenHosts[t.Host] = true
		}
		if cert.Name == name {
			selected = cert
		}
	}
	if selected.Name == "" {
		return c, certificate{}, errors.New("请指定清单中的一个证书名")
	}
	if production {
		if err := selected.configureMode(len(c.Certificates) == 1); err != nil {
			return c, certificate{}, err
		}
	}
	return c, selected, nil
}

func (cert *certificate) configureMode(single bool) error {
	if cert.Mode == "" {
		cert.Mode = os.Getenv("CERT_MODE")
	}
	switch cert.Mode {
	case "bootstrap", "notify":
	case "auto":
		if cert.ContactID == "" {
			cert.ContactID = os.Getenv("CAS_CONTACT_ID")
		}
		if !number.MatchString(cert.ContactID) {
			return errors.New("请配置 CAS 联系人 ID")
		}
		if ids := os.Getenv("CAS_RESOURCE_IDS"); single && ids != "" {
			parts := strings.Split(ids, ",")
			if len(parts) != len(cert.Targets) {
				return errors.New("CAS 资源数量与目标不符")
			}
			for i, id := range parts {
				if cert.Targets[i].ResourceID != "" {
					return errors.New("请勿同时配置两组 CAS 资源 ID")
				}
				cert.Targets[i].ResourceID = id
			}
		}
		seen := map[string]bool{}
		for _, t := range cert.Targets {
			if !number.MatchString(t.ResourceID) || seen[t.ResourceID] {
				return errors.New("每个目标需要不同的 CAS 资源 ID")
			}
			seen[t.ResourceID] = true
		}
	case "oss":
		for _, t := range cert.Targets {
			if !t.valid() {
				return errors.New("OSS 直绑目标需要桶名和地域")
			}
		}
	default:
		return errors.New("未设置签发模式或未同意正式条款")
	}
	return nil
}
