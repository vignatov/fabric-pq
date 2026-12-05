// SPDX-License-Identifier: Apache-2.0

package servicecred

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
)

// KeyPair identifies credential files relative to a private snapshot.
type KeyPair struct {
	Certificate string `json:"certificate"`
	PrivateKey  string `json:"private_key"`
}

func (d *Directory) LoadKeyPair(files KeyPair, usage x509.ExtKeyUsage) (tls.Certificate, []byte, []byte, error) {
	certPEM, err := d.Read(files.Certificate)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	keyPEM, err := d.Read(files.PrivateKey)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf("load service private key: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, nil, errors.New("invalid service certificate or private key")
	}
	if err := pqtls.CheckLocalCertificate(&pair, usage); err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return tls.Certificate{}, nil, nil, errors.New("invalid service leaf certificate")
	}
	return pair, certPEM, keyPEM, nil
}

func (d *Directory) LoadRoots(name string) (*x509.CertPool, []byte, error) {
	data, err := d.Read(name)
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	rest := bytes.TrimSpace(data)
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, nil, errors.New("invalid service trust anchors")
		}
		block, remainder := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, nil, errors.New("invalid service trust anchors")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA || !cert.BasicConstraintsValid {
			return nil, nil, errors.New("invalid service CA certificate")
		}
		pool.AddCert(cert)
		rest = bytes.TrimSpace(remainder)
	}
	if len(pool.Subjects()) == 0 {
		return nil, nil, errors.New("missing service trust anchors")
	}
	return pool, data, nil
}

func LeafDigest(value string) ([sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size || hex.EncodeToString(decoded) != value {
		return digest, errors.New("invalid service leaf SHA-256 fingerprint")
	}
	copy(digest[:], decoded)
	return digest, nil
}

func VerifyLeaf(chains [][]*x509.Certificate, want [sha256.Size]byte, role string) error {
	if len(chains) == 0 || len(chains[0]) == 0 || sha256.Sum256(chains[0][0].Raw) != want {
		return fmt.Errorf("unexpected verified %s certificate", role)
	}
	return nil
}
