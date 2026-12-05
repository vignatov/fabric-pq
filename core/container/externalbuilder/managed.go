// SPDX-License-Identifier: Apache-2.0

package externalbuilder

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json/v2"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/hyperledger/fabric/core/chaincode/persistence"
	"github.com/hyperledger/fabric/core/container/ccintf"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
)

const maxManagedPackageSize = 128 << 10

func managedServerInfo(data []byte) (*ccintf.ChaincodeServerInfo, error) {
	var meta ChaincodeServerUserData
	if err := json.Unmarshal(data, &meta, json.RejectUnknownMembers(true)); err != nil {
		return nil, errors.New("invalid managed CCAAS connection metadata")
	}
	if !meta.TLSRequired {
		return nil, errors.New("managed CCAAS requires tls_required=true")
	}
	if meta.TLSProfile != "" && meta.TLSProfile != pqtransport.ProfileV1 {
		return nil, errors.New("managed CCAAS metadata requests an incompatible TLS profile")
	}
	if meta.RootCert != "" || meta.ClientCert != "" || meta.ClientKey != "" {
		return nil, errors.New("managed CCAAS credentials must be provisioned outside the package")
	}
	if meta.Address != "" && pqtransport.ValidateServiceAddress(meta.Address) != nil {
		return nil, errors.New("invalid managed CCAAS metadata address")
	}
	if meta.Domain != "" && pqtransport.ValidateServerName(meta.Domain) != nil {
		return nil, errors.New("invalid managed CCAAS metadata hostname")
	}
	timeout := time.Duration(meta.DialTimeout)
	if timeout < 0 || timeout > 30*time.Second {
		return nil, errors.New("invalid managed CCAAS dial timeout")
	}
	if timeout == 0 {
		timeout = DialTimeout
	}
	return &ccintf.ChaincodeServerInfo{
		Address: meta.Address,
		Managed: true,
		ClientConfig: comm.ClientConfig{
			DialTimeout: timeout,
			KaOpts:      comm.DefaultKeepaliveOptions,
			SecOpts: comm.SecureOptions{
				UseTLS: true, RequireClientCert: true, ServerNameOverride: meta.Domain,
			},
		},
	}, nil
}

// ValidateManagedPackage guards lifecycle install before persistence. A managed
// CCAAS package contains only the outer manifest and inner connection metadata.
func ValidateManagedPackage(packageBytes []byte, pkg *persistence.ChaincodePackage) error {
	if !strings.EqualFold(pkg.Metadata.Type, "ccaas") {
		return nil
	}
	outer, err := managedArchive(packageBytes, persistence.MetadataFile, persistence.CodePackageFile)
	if err != nil {
		return err
	}
	var md persistence.ChaincodePackageMetadata
	if err := json.Unmarshal(outer[persistence.MetadataFile], &md, json.RejectUnknownMembers(true)); err != nil ||
		md != *pkg.Metadata || md.Path != "" || len(md.Label) > 128 {
		return errors.New("invalid managed CCAAS package manifest")
	}
	return validateManagedConnectionArchive(outer[persistence.CodePackageFile])
}

func validateManagedConnectionArchive(code []byte) error {
	inner, err := managedArchive(code, "connection.json")
	if err != nil {
		return err
	}
	var members map[string]any
	data := inner["connection.json"]
	if err := json.Unmarshal(data, &members); err != nil {
		return errors.New("invalid managed CCAAS package connection descriptor")
	}
	for _, name := range []string{"root_cert", "client_cert", "client_key"} {
		if _, exists := members[name]; exists {
			return errors.New("managed CCAAS package must omit credential fields")
		}
	}
	_, err = managedServerInfo(data)
	return err
}

func managedArchive(data []byte, names ...string) (map[string][]byte, error) {
	rejected := errors.New("managed CCAAS package must contain only approved public metadata")
	if len(data) > maxManagedPackageSize {
		return nil, rejected
	}
	raw := bytes.NewReader(data)
	gz, err := gzip.NewReader(raw)
	if err != nil {
		return nil, rejected
	}
	defer gz.Close()
	gz.Multistream(false)
	if gz.Name != "" || gz.Comment != "" || len(gz.Extra) != 0 {
		return nil, rejected
	}
	plain, err := io.ReadAll(io.LimitReader(gz, maxManagedPackageSize+1))
	if bytes.Contains(plain, []byte("PRIVATE KEY-----")) {
		return nil, errors.New("managed CCAAS package must omit private keys")
	}
	if err != nil || len(plain) > maxManagedPackageSize || raw.Len() != 0 {
		return nil, rejected
	}
	archive := bytes.NewReader(plain)
	stream := tar.NewReader(archive)
	entries := make(map[string][]byte, len(names))
	for _, name := range names {
		entries[name] = nil
	}
	for {
		header, err := stream.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || header.Typeflag != tar.TypeReg || header.Size <= 0 ||
			header.Size > int64(archive.Len()) || len(header.PAXRecords) != 0 || len(header.Xattrs) != 0 ||
			header.Linkname != "" || header.Uname != "" || header.Gname != "" {
			return nil, rejected
		}
		if old, ok := entries[header.Name]; !ok || old != nil {
			return nil, rejected
		}
		content, err := io.ReadAll(stream)
		if err != nil {
			return nil, rejected
		}
		entries[header.Name] = content
	}
	for _, content := range entries {
		if content == nil {
			return nil, rejected
		}
	}
	padding, err := io.ReadAll(archive)
	if err != nil || len(bytes.Trim(padding, "\x00")) != 0 {
		return nil, rejected
	}
	return entries, nil
}
