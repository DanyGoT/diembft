package diemcrypto

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeCluster puts a fresh n-replica key set in a temporary directory.
func writeCluster(t *testing.T, n int) string {
	t.Helper()
	dir := t.TempDir()
	privs, _, err := GenerateKeys(n)
	if err != nil {
		t.Fatalf("GenerateKeys: %v", err)
	}
	if err := WriteKeys(dir, privs); err != nil {
		t.Fatalf("WriteKeys: %v", err)
	}
	return dir
}

func TestReadKeysRoundTrip(t *testing.T) {
	const n = 4
	dir := writeCluster(t, n)

	priv, pubs, err := ReadKeys(dir, 2, n)
	if err != nil {
		t.Fatalf("ReadKeys: %v", err)
	}
	if len(pubs) != n {
		t.Errorf("ReadKeys returned %d public keys, want %d", len(pubs), n)
	}
	if !priv.PublicKey.Equal(pubs[2]) {
		t.Error("the private key read does not match the public key registered for the same ID")
	}

	certs, err := ReadCerts(dir, n)
	if err != nil {
		t.Fatalf("ReadCerts: %v", err)
	}
	cert, err := x509.ParseCertificate(certs[2])
	if err != nil {
		t.Fatalf("parse certificate 2: %v", err)
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != TLSIdentity(2) {
		t.Errorf("certificate 2 URIs = %v, want [%s]", cert.URIs, TLSIdentity(2))
	}
	if !priv.PublicKey.Equal(cert.PublicKey) {
		t.Error("certificate 2 is not over replica 2's key")
	}
}

// TestReadKeysServesSmallerCluster checks that one key set staged for the
// largest cluster serves a smaller one: the replica set is 1..n, not every key
// in the directory.
func TestReadKeysServesSmallerCluster(t *testing.T) {
	dir := writeCluster(t, 7)
	_, pubs, err := ReadKeys(dir, 2, 4)
	if err != nil {
		t.Fatalf("ReadKeys: %v", err)
	}
	if len(pubs) != 4 || pubs[4] == nil || pubs[5] != nil {
		t.Errorf("ReadKeys returned keys for %d replicas, want exactly 1..4", len(pubs))
	}
}

func TestReadKeysRejectsMissingKey(t *testing.T) {
	dir := writeCluster(t, 4)
	if err := os.Remove(filepath.Join(dir, "3.pub")); err != nil {
		t.Fatalf("remove 3.pub: %v", err)
	}
	_, _, err := ReadKeys(dir, 1, 4)
	if err == nil {
		t.Fatal("ReadKeys accepted a key set without 3.pub")
	}
	if !strings.Contains(err.Error(), "3.pub") {
		t.Errorf("ReadKeys error = %q, want it to name the missing 3.pub", err)
	}
}

func TestReadKeysRejectsEmptyDirectory(t *testing.T) {
	if _, _, err := ReadKeys(t.TempDir(), 1, 1); err == nil {
		t.Fatal("ReadKeys on an empty directory returned no error")
	}
}
