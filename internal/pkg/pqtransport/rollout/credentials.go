// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/enrollment"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/servicecred"
)

type CredentialObservation struct {
	Active         string
	Staged         string
	ActiveIdentity *servicecred.SnapshotIdentity
	StagedIdentity *servicecred.SnapshotIdentity
}

type CredentialManager interface {
	Authenticate(config *Config, member *Member) error
	ValidateInitial(member *Member) error
	ValidateReplacement(member *Member) error
	Observe(member *Member) (*CredentialObservation, error)
	Promote(member *Member) error
}

type LocalCredentials struct{}

func (LocalCredentials) Authenticate(config *Config, member *Member) error {
	if err := validateCredentialOwner(member); err != nil {
		return err
	}
	manifest, err := (enrollment.Evidence{
		Authority: member.Unit.Enrollment.Authority,
		Manifest:  member.Unit.Enrollment.Manifest,
		History:   member.Unit.Enrollment.History,
	}).Load()
	if err != nil {
		return err
	}
	if manifest.Mode != enrollment.Protected || manifest.Profile != pqtransport.ProfileV1 {
		return errors.New("rollout enrollment is not protected with pactway-pq-tls-v1")
	}
	if manifest.Network != config.Network || manifest.Node != member.Node {
		return errors.New("rollout enrollment identity conflicts with approved plan")
	}
	kind, err := manifest.NodeKind()
	if err != nil {
		return err
	}
	if kind != "orderer" || manifest.Executable != member.Executable.Path {
		return errors.New("rollout enrollment does not select the approved orderer executable")
	}
	if manifest.ServiceCredentials == "" || manifest.ServiceCredentials != member.ServiceCredentials {
		return errors.New("signed enrollment service credential selection conflicts with rollout plan")
	}
	if err := enrollment.AuthenticateProtected(manifest); err != nil {
		return fmt.Errorf("authenticate protected rollout enrollment: %w", err)
	}
	if err := validateExecutableDigest(member.Executable); err != nil {
		return err
	}
	return nil
}

func (LocalCredentials) ValidateInitial(member *Member) error {
	observation, err := (LocalCredentials{}).Observe(member)
	if err != nil {
		return err
	}
	return validateObservation(member, observation, true)
}

func (LocalCredentials) ValidateReplacement(member *Member) error {
	observation, err := (LocalCredentials{}).Observe(member)
	if err != nil {
		return err
	}
	if observation.Active != member.Replacement.Name || observation.Staged != "" {
		return errors.New("active replacement credential selection is incomplete")
	}
	return validateObservation(member, observation, false)
}

func (LocalCredentials) Observe(member *Member) (*CredentialObservation, error) {
	root, err := servicecred.Open(member.ServiceCredentials)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	active, err := root.Selection("active")
	if err != nil {
		return nil, err
	}
	staged := ""
	stagedIdentity := (*servicecred.SnapshotIdentity)(nil)
	value, err := root.Selection("staged")
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		staged = value
		stagedIdentity, err = servicecred.InspectSnapshot(member.ServiceCredentials, staged)
		if err != nil {
			return nil, err
		}
	}
	activeIdentity, err := servicecred.InspectSnapshot(member.ServiceCredentials, active)
	if err != nil {
		return nil, err
	}
	return &CredentialObservation{
		Active: active, Staged: staged, ActiveIdentity: activeIdentity, StagedIdentity: stagedIdentity,
	}, nil
}

func (LocalCredentials) Promote(member *Member) error {
	observation, err := (LocalCredentials{}).Observe(member)
	if err != nil {
		return err
	}
	if observation.Active != member.ActiveSnapshot {
		if observation.Active != member.Replacement.Name ||
			(observation.Staged != "" && observation.Staged != member.Replacement.Name) {
			return errors.New("credential promotion is not replayable with the durable rollout intent")
		}
	}
	if err := validateObservation(member, observation, false); err != nil {
		return err
	}
	return servicecred.PromoteStaged(member.ServiceCredentials, member.Replacement.Name)
}

func validateObservation(member *Member, observation *CredentialObservation, requireInitial bool) error {
	if observation == nil || observation.ActiveIdentity == nil {
		return errors.New("missing active service credential observation")
	}
	active := observation.ActiveIdentity
	switch observation.Active {
	case member.ActiveSnapshot:
		if active.ServerName != member.AdminServerName || active.ServerLeaf != member.ActiveServerLeaf ||
			!slices.Contains(active.AuthorizedClients, member.CurrentClient.ClientLeaf) {
			return errors.New("active admin snapshot conflicts with approved current identity")
		}
		if err := validateAdminAccess(member.CurrentClient, active); err != nil {
			return err
		}
	case member.Replacement.Name:
		if err := validateReplacementSnapshot(member, active); err != nil {
			return err
		}
		if err := validateAdminAccess(member.Replacement.ReplacementClient, active); err != nil {
			return err
		}
	default:
		return errors.New("unapproved active service credential snapshot")
	}
	if requireInitial {
		if observation.Active != member.ActiveSnapshot || observation.Staged != member.Replacement.Name {
			return errors.New("rollout preparation requires active original and matching staged replacement")
		}
	}
	if observation.Staged != "" {
		if observation.Staged != member.Replacement.Name || observation.StagedIdentity == nil {
			return errors.New("unapproved staged service credential snapshot")
		}
		if err := validateReplacementSnapshot(member, observation.StagedIdentity); err != nil {
			return err
		}
		if err := validateAdminAccess(member.Replacement.ReplacementClient, observation.StagedIdentity); err != nil {
			return err
		}
	}
	return nil
}

func validateReplacementSnapshot(member *Member, identity *servicecred.SnapshotIdentity) error {
	if identity.Name != member.Replacement.Name ||
		identity.ServerName != member.AdminServerName ||
		identity.ServerLeaf != member.Replacement.ServerLeaf ||
		!slices.Equal(identity.AuthorizedClients, sortedClone(member.Replacement.AuthorizedClientLeaves)) {
		return errors.New("replacement credential snapshot conflicts with protected rollout approval")
	}
	return nil
}

func sortedClone(values []string) []string {
	result := slices.Clone(values)
	slices.Sort(result)
	return result
}

func validateAdminAccess(access AdminAccess, snapshot *servicecred.SnapshotIdentity) error {
	rootsPEM, err := os.ReadFile(access.CA)
	if err != nil {
		return fmt.Errorf("read supervisor admin server roots: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootsPEM) {
		return errors.New("invalid supervisor admin server roots")
	}
	certPEM, err := os.ReadFile(access.Certificate)
	if err != nil {
		return fmt.Errorf("read supervisor admin client certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(access.PrivateKey)
	if err != nil {
		return fmt.Errorf("read supervisor admin private key: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return errors.New("invalid supervisor admin client key pair")
	}
	if err := pqtls.CheckLocalCertificate(&pair, x509.ExtKeyUsageClientAuth); err != nil {
		return err
	}
	digest := sha256.Sum256(pair.Certificate[0])
	if hex.EncodeToString(digest[:]) != access.ClientLeaf || !slices.Contains(snapshot.AuthorizedClients, access.ClientLeaf) {
		return errors.New("supervisor admin client conflicts with authorized snapshot leaf")
	}
	clientRoots := x509.NewCertPool()
	if !clientRoots.AppendCertsFromPEM(snapshot.ClientRootsPEM) {
		return errors.New("invalid snapshot client trust roots")
	}
	clientLeaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	if _, err := clientLeaf.Verify(x509.VerifyOptions{
		Roots: clientRoots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return fmt.Errorf("supervisor client is not trusted by admin snapshot: %w", err)
	}
	block, _ := pem.Decode(snapshot.CertificatePEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("invalid snapshot server certificate")
	}
	serverLeaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	if err := serverLeaf.VerifyHostname(snapshot.ServerName); err != nil {
		return err
	}
	if _, err := serverLeaf.Verify(x509.VerifyOptions{
		Roots: roots, DNSName: snapshot.ServerName, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fmt.Errorf("supervisor roots do not trust the approved admin server: %w", err)
	}
	return nil
}

func validateExecutableDigest(executable Executable) error {
	file, err := os.Open(filepath.Clean(executable.Path))
	if err != nil {
		return fmt.Errorf("open rollout executable: %w", err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return fmt.Errorf("hash rollout executable: %w", err)
	}
	if hex.EncodeToString(hash.Sum(nil)) != executable.SHA256 {
		return fmt.Errorf("rollout executable digest conflicts with protected plan: %s", executable.Path)
	}
	return nil
}
