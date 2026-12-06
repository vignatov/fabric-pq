// SPDX-License-Identifier: Apache-2.0

// Package rollout coordinates protected orderer administration credential
// replacement without becoming a policy or cryptographic authority.
package rollout

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	FormatVersion = 1
	Profile       = "pactway-pq-tls-v1"
	maxInputSize  = 1 << 20
)

var (
	componentName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	unitName      = regexp.MustCompile(`^[A-Za-z0-9_.@:-]+\.service$`)
)

// Config is an operator-protected single-VM rollout plan. It is intentionally
// data-only: executable selection and trust remain controlled by enrollment.
type Config struct {
	Version             int            `json:"version"`
	RolloutID           string         `json:"rollout_id"`
	Network             string         `json:"network"`
	Channel             string         `json:"channel"`
	StateDir            string         `json:"state_dir"`
	LockFile            string         `json:"lock_file"`
	OSNAdmin            Executable     `json:"osnadmin"`
	MinimumQuorum       int            `json:"minimum_quorum"`
	MemberStartTimeout  uint64         `json:"member_start_timeout_seconds"`
	VerificationTimeout uint64         `json:"verification_timeout_seconds"`
	Members             []Member       `json:"members"`
	Source              SourceEvidence `json:"source"`
}

type SourceEvidence struct {
	Commit string `json:"commit"`
	Tree   string `json:"tree"`
}

type Executable struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type EnrollmentEvidence struct {
	Authority string `json:"authority"`
	Manifest  string `json:"manifest"`
	History   string `json:"history"`
}

type Unit struct {
	Name           string             `json:"name"`
	FragmentPath   string             `json:"fragment_path"`
	FragmentSHA256 string             `json:"fragment_sha256"`
	User           string             `json:"user"`
	Launcher       string             `json:"launcher"`
	Enrollment     EnrollmentEvidence `json:"enrollment"`
}

type AdminAccess struct {
	CA          string `json:"ca"`
	Certificate string `json:"certificate"`
	PrivateKey  string `json:"private_key"`
	ClientLeaf  string `json:"client_leaf"`
}

type SnapshotPlan struct {
	Name                   string      `json:"name"`
	Generation             uint64      `json:"generation"`
	ServerLeaf             string      `json:"server_leaf"`
	AuthorizedClientLeaves []string    `json:"authorized_client_leaves"`
	RevokedClientLeaves    []string    `json:"revoked_client_leaves"`
	ReplacementClient      AdminAccess `json:"replacement_client"`
}

type RaftIdentity struct {
	Address    string `json:"address"`
	ClientLeaf string `json:"client_leaf"`
	ServerLeaf string `json:"server_leaf"`
}

type DeliveryClient struct {
	Address    string      `json:"address"`
	ServerName string      `json:"server_name"`
	ServerLeaf string      `json:"server_leaf"`
	TLS        AdminAccess `json:"tls"`
	MSPDir     string      `json:"msp_dir"`
	MSPID      string      `json:"msp_id"`
}

type Member struct {
	Name               string         `json:"name"`
	Node               string         `json:"node"`
	Executable         Executable     `json:"executable"`
	Unit               Unit           `json:"unit"`
	ServiceCredentials string         `json:"service_credentials"`
	ActiveSnapshot     string         `json:"active_snapshot"`
	ActiveServerLeaf   string         `json:"active_server_leaf"`
	CurrentClient      AdminAccess    `json:"current_client"`
	Replacement        SnapshotPlan   `json:"replacement"`
	AdminAddress       string         `json:"admin_address"`
	AdminServerName    string         `json:"admin_server_name"`
	Delivery           DeliveryClient `json:"delivery"`
	Raft               RaftIdentity   `json:"raft"`
}

func LoadConfig(path string) (*Config, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat rollout config: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("rollout config must be a regular non-symlink file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rollout config: %w", err)
	}
	var config Config
	if err := decodeStrict(data, &config); err != nil {
		return nil, fmt.Errorf("decode rollout config: %w", err)
	}
	if err := config.Validate(); err != nil {
		return nil, err
	}
	return &config, nil
}

func (c *Config) Validate() error {
	if c == nil || c.Version != FormatVersion {
		return errors.New("unsupported rollout config version")
	}
	if c.RolloutID == "" || !componentName.MatchString(c.RolloutID) {
		return errors.New("invalid rollout identifier")
	}
	if c.Network == "" || strings.TrimSpace(c.Network) != c.Network {
		return errors.New("invalid rollout network")
	}
	if c.Channel == "" || strings.TrimSpace(c.Channel) != c.Channel {
		return errors.New("invalid rollout channel")
	}
	if c.MinimumQuorum != 2 || len(c.Members) != 3 {
		return errors.New("initial rollout profile requires exactly three members and quorum two")
	}
	if c.MemberStartTimeout == 0 || c.VerificationTimeout == 0 {
		return errors.New("rollout timeouts must be nonzero")
	}
	for name, path := range map[string]string{
		"state directory": c.StateDir,
		"lock file":       c.LockFile,
		"osnadmin":        c.OSNAdmin.Path,
	} {
		if err := cleanAbsolute(name, path); err != nil {
			return err
		}
	}
	if filepath.Dir(c.LockFile) != c.StateDir {
		return errors.New("rollout lock file must be inside the protected state directory")
	}
	if err := validateDigest(c.OSNAdmin.SHA256); err != nil {
		return fmt.Errorf("osnadmin executable: %w", err)
	}
	if err := c.validateSource(); err != nil {
		return err
	}
	names := make(map[string]struct{}, len(c.Members))
	nodes := make(map[string]struct{}, len(c.Members))
	units := make(map[string]struct{}, len(c.Members))
	services := make(map[string]struct{}, len(c.Members))
	for i := range c.Members {
		member := &c.Members[i]
		if err := member.validate(i); err != nil {
			return fmt.Errorf("member %d: %w", i, err)
		}
		for _, item := range []struct {
			key   string
			set   map[string]struct{}
			label string
		}{
			{member.Name, names, "member name"},
			{member.Node, nodes, "node"},
			{member.Unit.Name, units, "systemd unit"},
			{member.ServiceCredentials, services, "service credential directory"},
		} {
			if _, ok := item.set[item.key]; ok {
				return fmt.Errorf("duplicate %s %q", item.label, item.key)
			}
			item.set[item.key] = struct{}{}
		}
	}
	return nil
}

func (c *Config) validateSource() error {
	for label, value := range map[string]string{"commit": c.Source.Commit, "tree": c.Source.Tree} {
		raw, err := hex.DecodeString(value)
		if err != nil || len(raw) != 20 || hex.EncodeToString(raw) != value {
			return fmt.Errorf("invalid source %s reference", label)
		}
	}
	return nil
}

func (m *Member) validate(index int) error {
	if m.Name == "" || !componentName.MatchString(m.Name) {
		return errors.New("invalid member name")
	}
	if m.Node == "" || strings.TrimSpace(m.Node) != m.Node {
		return errors.New("invalid enrollment node")
	}
	if err := cleanAbsolute("orderer executable", m.Executable.Path); err != nil {
		return err
	}
	if err := validateDigest(m.Executable.SHA256); err != nil {
		return fmt.Errorf("orderer executable: %w", err)
	}
	for label, path := range map[string]string{
		"service credentials":  m.ServiceCredentials,
		"launcher":             m.Unit.Launcher,
		"unit fragment":        m.Unit.FragmentPath,
		"enrollment authority": m.Unit.Enrollment.Authority,
		"enrollment manifest":  m.Unit.Enrollment.Manifest,
		"enrollment history":   m.Unit.Enrollment.History,
	} {
		if err := cleanAbsolute(label, path); err != nil {
			return err
		}
	}
	if !unitName.MatchString(m.Unit.Name) {
		return errors.New("invalid systemd unit name")
	}
	if m.Unit.User == "" || m.Unit.User != "fabric-pq" {
		return errors.New("managed unit must use the fabric-pq service account")
	}
	if err := validateDigest(m.Unit.FragmentSHA256); err != nil {
		return fmt.Errorf("systemd fragment digest: %w", err)
	}
	if !strings.HasPrefix(m.ActiveSnapshot, "snapshot-") || !componentName.MatchString(m.ActiveSnapshot) {
		return errors.New("invalid active snapshot name")
	}
	if err := validateFingerprint(m.ActiveServerLeaf); err != nil {
		return fmt.Errorf("active server leaf: %w", err)
	}
	if err := validateAccess("current client", m.CurrentClient); err != nil {
		return err
	}
	if err := m.Replacement.validate(); err != nil {
		return err
	}
	if m.Replacement.Name == m.ActiveSnapshot || m.Replacement.ServerLeaf == m.ActiveServerLeaf {
		return errors.New("replacement must differ from active snapshot and server identity")
	}
	if strings.TrimSpace(m.AdminServerName) != m.AdminServerName || m.AdminServerName == "" {
		return errors.New("invalid admin server name")
	}
	if err := validateAddress("admin", m.AdminAddress); err != nil {
		return err
	}
	if err := m.Delivery.validate(); err != nil {
		return err
	}
	if err := validateAddress("Raft", m.Raft.Address); err != nil {
		return err
	}
	if err := validateFingerprint(m.Raft.ClientLeaf); err != nil {
		return fmt.Errorf("Raft client leaf: %w", err)
	}
	if err := validateFingerprint(m.Raft.ServerLeaf); err != nil {
		return fmt.Errorf("Raft server leaf: %w", err)
	}
	return nil
}

func (d DeliveryClient) validate() error {
	if err := validateAddress("Deliver", d.Address); err != nil {
		return err
	}
	if d.ServerName == "" || strings.TrimSpace(d.ServerName) != d.ServerName {
		return errors.New("invalid Deliver server name")
	}
	if err := validateFingerprint(d.ServerLeaf); err != nil {
		return fmt.Errorf("Deliver server leaf: %w", err)
	}
	if err := validateAccess("Deliver client", d.TLS); err != nil {
		return err
	}
	if err := cleanAbsolute("Deliver MSP directory", d.MSPDir); err != nil {
		return err
	}
	if d.MSPID == "" || strings.TrimSpace(d.MSPID) != d.MSPID {
		return errors.New("invalid Deliver MSP ID")
	}
	return nil
}

func (s SnapshotPlan) validate() error {
	if !strings.HasPrefix(s.Name, "snapshot-") || !componentName.MatchString(s.Name) {
		return errors.New("invalid replacement snapshot name")
	}
	if s.Generation == 0 {
		return errors.New("replacement generation must be nonzero")
	}
	if err := validateFingerprint(s.ServerLeaf); err != nil {
		return fmt.Errorf("replacement server leaf: %w", err)
	}
	if err := validateAccess("replacement client", s.ReplacementClient); err != nil {
		return err
	}
	if len(s.AuthorizedClientLeaves) == 0 {
		return errors.New("replacement snapshot requires authorized client leaves")
	}
	authorized := make(map[string]bool, len(s.AuthorizedClientLeaves))
	for _, value := range s.AuthorizedClientLeaves {
		if err := validateFingerprint(value); err != nil {
			return fmt.Errorf("authorized client leaf: %w", err)
		}
		authorized[value] = true
	}
	if !authorized[s.ReplacementClient.ClientLeaf] {
		return errors.New("replacement client is not authorized by the replacement snapshot")
	}
	revoked := make(map[string]bool, len(s.RevokedClientLeaves))
	for _, value := range s.RevokedClientLeaves {
		if err := validateFingerprint(value); err != nil {
			return fmt.Errorf("revoked client leaf: %w", err)
		}
		if authorized[value] {
			return errors.New("revoked client is also authorized")
		}
		revoked[value] = true
	}
	return nil
}

func (c *Config) Digest() (string, error) {
	data, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

func (c *Config) Member(index int) (*Member, error) {
	if c == nil || index < 0 || index >= len(c.Members) {
		return nil, errors.New("rollout member index is out of range")
	}
	return &c.Members[index], nil
}

func decodeStrict(data []byte, out any) error {
	if len(data) > maxInputSize {
		return errors.New("input is too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}

func cleanAbsolute(label, path string) error {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("%s must be an absolute clean path", label)
	}
	return nil
}

func validateAddress(label, address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || port == "" {
		return fmt.Errorf("invalid %s address", label)
	}
	return nil
}

func validateAccess(label string, access AdminAccess) error {
	for field, path := range map[string]string{"CA": access.CA, "certificate": access.Certificate, "private key": access.PrivateKey} {
		if err := cleanAbsolute(label+" "+field, path); err != nil {
			return err
		}
	}
	if err := validateFingerprint(access.ClientLeaf); err != nil {
		return fmt.Errorf("%s leaf: %w", label, err)
	}
	return nil
}

func validateFingerprint(value string) error {
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != sha256.Size || hex.EncodeToString(raw) != value {
		return errors.New("invalid SHA-256 fingerprint")
	}
	return nil
}

func validateDigest(value string) error {
	return validateFingerprint(value)
}
