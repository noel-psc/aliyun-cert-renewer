package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

// An existing account with a reusable authorization must not write DNS or
// start a new registration under a different key.
func TestReusedAuthorization(t *testing.T) {
	account, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var leaf []byte
	const order = `{"status":"ready","authorizations":["https://ca.invalid/auth"],"finalize":"https://ca.invalid/final"}`
	fn := transport(func(r *http.Request) *http.Response {
		resp := func(status int, s string) *http.Response {
			res := response(status, s)
			res.Header.Set("Replay-Nonce", "nonce")
			return res
		}
		switch r.URL.Path {
		case "/directory":
			return resp(200, `{"newAccount":"https://ca.invalid/register","newNonce":"https://ca.invalid/nonce","newOrder":"https://ca.invalid/new"}`)
		case "/nonce":
			return resp(200, "")
		case "/register":
			res := resp(200, `{"status":"valid"}`)
			res.Header.Set("Location", "https://ca.invalid/account")
			return res
		case "/new":
			res := resp(201, order)
			res.Header.Set("Location", "https://ca.invalid/order")
			return res
		case "/auth":
			return resp(200, `{"status":"valid","identifier":{"type":"dns","value":"cdn.example.org"}}`)
		case "/order":
			res := resp(200, order)
			res.Header.Set("Location", "https://ca.invalid/order")
			return res
		case "/final":
			var jws struct{ Payload string }
			if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
				t.Fatal(err)
			}
			payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
			if err != nil {
				t.Fatal(err)
			}
			var req struct{ CSR string }
			if err = json.Unmarshal(payload, &req); err != nil {
				t.Fatal(err)
			}
			der, err := base64.RawURLEncoding.DecodeString(req.CSR)
			if err != nil {
				t.Fatal(err)
			}
			csr, err := x509.ParseCertificateRequest(der)
			if err != nil || csr.CheckSignature() != nil || len(csr.DNSNames) != 1 || csr.DNSNames[0] != "cdn.example.org" {
				t.Fatal("wrong CSR")
			}
			ca := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, PublicKey: &account.PublicKey}
			leaf, err = x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: csr.DNSNames, NotAfter: time.Now().Add(time.Hour)}, ca, csr.PublicKey, account)
			if err != nil {
				t.Fatal(err)
			}
			return resp(200, `{"status":"valid","certificate":"https://ca.invalid/chain"}`)
		case "/chain":
			return resp(200, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf})))
		}
		t.Fatal("unexpected ACME call")
		return nil
	})
	client := &acme.Client{Key: account, DirectoryURL: "https://ca.invalid/directory", HTTPClient: &http.Client{Transport: fn}}
	cert := certificate{Domain: "cdn.example.org", Targets: []target{{Host: "cdn.example.org"}}}
	saved := false
	err = orderCertificate(t.Context(), nil, client, cert, func(chain [][]byte, key *rsa.PrivateKey) error {
		parsed, err := x509.ParseCertificate(chain[0])
		if err != nil || !key.PublicKey.Equal(parsed.PublicKey) {
			t.Fatal("issued key mismatch")
		}
		saved = true
		return nil
	})
	if err != nil || !saved || client.KID != "https://ca.invalid/account" {
		t.Fatal("registration reuse failed", err)
	}
}
