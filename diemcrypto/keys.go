package diemcrypto

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
)

// Key material is distributed out of band, as PEM files in one directory:
// <id>.key holds replica id's private key, <id>.pub its public key and <id>.crt
// its TLS certificate. This is the smallest thing that lets a cluster start;
// it is not a key management story, and the report says so.

// WriteKeys writes every replica's key pair and certificate into dir as PEM.
func WriteKeys(dir string, privs map[uint32]*ecdsa.PrivateKey) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	certs, err := Certificates(privs)
	if err != nil {
		return err
	}
	for id, key := range privs {
		if err := writePEM(filepath.Join(dir, fmt.Sprintf("%d.crt", id)), "CERTIFICATE", certs[id], 0o644); err != nil {
			return err
		}
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return fmt.Errorf("replica %d private key: %w", id, err)
		}
		if err := writePEM(filepath.Join(dir, fmt.Sprintf("%d.key", id)), "EC PRIVATE KEY", der, 0o600); err != nil {
			return err
		}
		der, err = x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			return fmt.Errorf("replica %d public key: %w", id, err)
		}
		if err := writePEM(filepath.Join(dir, fmt.Sprintf("%d.pub", id)), "PUBLIC KEY", der, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// ReadKeys reads replica id's private key and the public keys of replicas
// 1..n from dir. Those n keys are the replica set, and so the quorum, so one
// directory can serve any cluster of at most as many replicas as it holds.
func ReadKeys(dir string, id uint32, n int) (*ecdsa.PrivateKey, map[uint32]*ecdsa.PublicKey, error) {
	der, err := readPEM(filepath.Join(dir, fmt.Sprintf("%d.key", id)), "EC PRIVATE KEY")
	if err != nil {
		return nil, nil, err
	}
	priv, err := x509.ParseECPrivateKey(der)
	if err != nil {
		return nil, nil, fmt.Errorf("replica %d private key: %w", id, err)
	}
	pubs, err := ReadPublicKeys(dir, n)
	if err != nil {
		return nil, nil, err
	}
	return priv, pubs, nil
}

// ReadPublicKeys reads the public keys of replicas 1..n from dir.
func ReadPublicKeys(dir string, n int) (map[uint32]*ecdsa.PublicKey, error) {
	if n < 1 {
		return nil, fmt.Errorf("no replicas to read public keys for from %s", dir)
	}
	pubs := make(map[uint32]*ecdsa.PublicKey, n)
	for id := uint32(1); int(id) <= n; id++ {
		name := fmt.Sprintf("%d.pub", id)
		der, err := readPEM(filepath.Join(dir, name), "PUBLIC KEY")
		if err != nil {
			return nil, err
		}
		key, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		pub, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("%s: not an ECDSA public key", name)
		}
		pubs[id] = pub
	}
	return pubs, nil
}

// ReadCerts reads the certificates of replicas 1..n from dir.
func ReadCerts(dir string, n int) (map[uint32][]byte, error) {
	certs := make(map[uint32][]byte, n)
	for id := uint32(1); int(id) <= n; id++ {
		der, err := readPEM(filepath.Join(dir, fmt.Sprintf("%d.crt", id)), "CERTIFICATE")
		if err != nil {
			return nil, err
		}
		certs[id] = der
	}
	return certs, nil
}

func writePEM(path, blockType string, der []byte, mode os.FileMode) error {
	b := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if err := os.WriteFile(path, b, mode); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func readPEM(path, blockType string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != blockType {
		return nil, fmt.Errorf("%s: not a %s PEM block", path, blockType)
	}
	return block.Bytes, nil
}
