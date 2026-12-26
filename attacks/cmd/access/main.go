// SPDX-License-Identifier: AGPL-3.0-only

// Command access stands in for Cloudflare Access in the lab. It serves the
// signing keys the gateway checks tokens against. The attack runner holds the
// private keys and makes the tokens, good and bad.
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"
)

// Host is the team name the lab gateway is set up with.
const host = "lab-team.cloudflareaccess.com"

func main() {
	log.SetFlags(0)
	if len(os.Args) != 3 {
		log.Fatal("usage: access gen|serve DIR, or access dns FILE")
	}
	dir := os.Args[2]
	var err error
	switch os.Args[1] {
	case "gen":
		err = gen(dir)
	case "dns":
		err = serveDNS(dir)
	case "serve":
		err = serve(dir)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		log.Fatal(err)
	}
}

func writePEM(path, kind string, der []byte) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600)
}

// gen makes a certificate authority, a TLS certificate, a signing key and the
// gateway's SSH key, all new for each lab.
func gen(dir string) error {
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CooperPear lab CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(7 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	tlsKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(7 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &tlsKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	tlsDER, err := x509.MarshalPKCS8PrivateKey(tlsKey)
	if err != nil {
		return err
	}
	sign, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	signDER, err := x509.MarshalPKCS8PrivateKey(sign)
	if err != nil {
		return err
	}
	sshPub, sshKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	sshPEM, err := ssh.MarshalPrivateKey(sshKey, "cooperpear-lab")
	if err != nil {
		return err
	}
	pub, err := ssh.NewPublicKey(sshPub)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "ssh_key.pub"), ssh.MarshalAuthorizedKey(pub), 0o600); err != nil {
		return err
	}
	for _, f := range []struct {
		name, kind string
		der        []byte
	}{
		{"ca.crt", "CERTIFICATE", caDER},
		{"tls.crt", "CERTIFICATE", leafDER},
		{"tls.key", "PRIVATE KEY", tlsDER},
		{"sign.key", "PRIVATE KEY", signDER},
		{"ssh_key", sshPEM.Type, sshPEM.Bytes},
	} {
		if err := writePEM(filepath.Join(dir, f.name), f.kind, f.der); err != nil {
			return err
		}
	}
	return nil
}

func serve(dir string) error {
	data, err := os.ReadFile(filepath.Join(dir, "sign.key"))
	if err != nil {
		return err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return fmt.Errorf("sign.key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return err
	}
	pub := k.(*rsa.PrivateKey).PublicKey
	keys, err := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kid": "lab-key-1", "kty": "RSA", "alg": "RS256", "use": "sig",
		"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}}})
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /cdn-cgi/access/certs", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(keys)
	})
	s := &http.Server{Addr: ":443", Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	return s.ListenAndServeTLS(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
}
