//go:build ignore

// ops36_node_ca_drill_tool is the helper of ops36_node_ca_drill.sh, the
// containerised drill of docs/runbooks/node-ca-replacement.md. It is built with
// `go build` inside the disposable drill container only. Never use its output
// outside a drill.
//
//	tls DIR             DIR/server-ca.pem, tls.crt, tls.key for https://127.0.0.1
//	ca MINUTES DIR      a node CA shaped like nodepki.CreateCA, valid MINUTES
//	                    (the product's node-ca-init makes 1 to 3 whole years, default 3)
//	hash FILE           PEM-file SHA-256, DER SHA-256, NotAfter of a certificate
//	jget FILE KEY[.KEY] one JSON string/number/bool field (never a whole document)
//	sql DSN QUERY       rows of a read-only or DDL statement, tab-separated
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func fail(err error) {
	fmt.Fprintln(os.Stderr, "drill-tool:", err)
	os.Exit(1)
}

func write(path, kind string, der []byte, mode os.FileMode) {
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), mode); err != nil {
		fail(err)
	}
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		fail(err)
	}
	return n.Add(n, big.NewInt(1))
}

func main() {
	a := os.Args[1:]
	switch {
	case len(a) == 2 && a[0] == "tls":
		tlsMaterial(a[1])
	case len(a) == 3 && a[0] == "ca":
		minutes, err := strconv.Atoi(a[1])
		if err != nil || minutes < 1 {
			fail(fmt.Errorf("bad minutes"))
		}
		shortCA(time.Duration(minutes)*time.Minute, a[2])
	case len(a) == 2 && a[0] == "hash":
		hashCert(a[1])
	case len(a) == 3 && a[0] == "jget":
		jget(a[1], a[2])
	case len(a) == 3 && a[0] == "sql":
		query(a[1], a[2])
	default:
		fail(fmt.Errorf("usage: tls DIR | ca MINUTES DIR | hash FILE | jget FILE KEY | sql DSN QUERY"))
	}
}

func tlsMaterial(dir string) {
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fail(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "ops36 drill server CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		fail(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fail(err)
	}
	leafTmpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "127.0.0.1"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(47 * time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		fail(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		fail(err)
	}
	write(filepath.Join(dir, "server-ca.pem"), "CERTIFICATE", caDER, 0o644)
	write(filepath.Join(dir, "tls.crt"), "CERTIFICATE", leafDER, 0o644)
	write(filepath.Join(dir, "tls.key"), "PRIVATE KEY", keyDER, 0o600)
}

func shortCA(lifetime time.Duration, dir string) {
	if err := os.Mkdir(dir, 0o700); err != nil {
		fail(err)
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fail(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "Agents Cloud node CA"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(lifetime), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, public, key)
	if err != nil {
		fail(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		fail(err)
	}
	write(filepath.Join(dir, "ca.pem"), "CERTIFICATE", der, 0o600)
	write(filepath.Join(dir, "ca-key.pem"), "PRIVATE KEY", raw, 0o600)
}

func hashCert(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		fail(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		fail(fmt.Errorf("not a certificate"))
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		fail(err)
	}
	file := sha256.Sum256(raw)
	der := sha256.Sum256(cert.Raw)
	fmt.Printf("%s %s %s\n", hex.EncodeToString(file[:]), hex.EncodeToString(der[:]), cert.NotAfter.UTC().Format(time.RFC3339))
}

func jget(path, key string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		fail(err)
	}
	var v any
	if err = json.Unmarshal(raw, &v); err != nil {
		fail(err)
	}
	for _, k := range strings.Split(key, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			fail(fmt.Errorf("no field %s", key))
		}
		v = m[k]
	}
	switch x := v.(type) {
	case string, float64, bool, nil:
		fmt.Println(x)
	default:
		fail(fmt.Errorf("field %s is not a scalar", key))
	}
}

func query(dsn, q string) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		fail(err)
	}
	defer db.Close()
	rows, err := db.Query(q)
	if err != nil {
		fail(err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	for rows.Next() {
		vals := make([]sql.NullString, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err = rows.Scan(ptrs...); err != nil {
			fail(err)
		}
		out := make([]string, len(cols))
		for i, v := range vals {
			out[i] = v.String
			if !v.Valid {
				out[i] = "NULL"
			}
		}
		fmt.Println(strings.Join(out, "\t"))
	}
	if err = rows.Err(); err != nil {
		fail(err)
	}
}
