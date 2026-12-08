/*
SPDX-License-Identifier: Apache-2.0
*/

package enrollment

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
)

const (
	LegacyGenesisRosterDomain = "fabric-pq/legacy-genesis-roster/v1\x00"
	LegacyGenesisFormatV1     = "fabric-pq/legacy-genesis-roster/v1"
	LegacyGenesisClass        = "LEGACY_PROTECTED"
)

// LegacyGenesisRoster freezes the operator-approved historical exceptions for
// one protected node at one controlled cutover.
type LegacyGenesisRoster struct {
	FormatVersion string               `json:"format_version"`
	CutoverID     string               `json:"cutover_id"`
	RosterVersion uint64               `json:"roster_version"`
	Network       string               `json:"network"`
	Node          string               `json:"node"`
	Channels      []LegacyGenesisEntry `json:"channels"`
}

// LegacyGenesisEntry binds one historical channel to exact genesis and
// migration-checkpoint evidence. A signature authenticates the operator
// decision; it does not itself prove the channel's original creation date.
type LegacyGenesisEntry struct {
	Class             string `json:"class"`
	Channel           string `json:"channel"`
	GenesisHash       string `json:"genesis_hash"`
	CheckpointVersion uint64 `json:"checkpoint_version"`
	CheckpointDigest  string `json:"checkpoint_digest"`
}

func validateLegacyAllowlistManifest(manifest *Manifest) error {
	hasPath := manifest.LegacyAllowlist != ""
	hasDigest := manifest.LegacyAllowlistDigest != ""
	if hasPath != hasDigest {
		return errors.New("legacy allowlist path and digest must be provided together")
	}
	if !hasPath {
		return nil
	}
	if manifest.Mode != Protected {
		return errors.New("baseline enrollment cannot contain a legacy allowlist")
	}
	if !filepath.IsAbs(manifest.LegacyAllowlist) ||
		filepath.Clean(manifest.LegacyAllowlist) != manifest.LegacyAllowlist {
		return errors.New("legacy allowlist path must be absolute and clean")
	}
	decoded, err := hex.DecodeString(manifest.LegacyAllowlistDigest)
	if err != nil || len(decoded) != sha256.Size ||
		hex.EncodeToString(decoded) != manifest.LegacyAllowlistDigest {
		return errors.New("invalid legacy allowlist digest")
	}
	return nil
}

func validateLegacyAllowlistLocation(manifest *Manifest) error {
	if manifest.LegacyAllowlist == "" {
		return nil
	}
	roster, err := filepath.EvalSymlinks(manifest.LegacyAllowlist)
	if err != nil {
		return fmt.Errorf("resolve legacy allowlist: %w", err)
	}
	for _, root := range []string{manifest.StateDir, manifest.LedgerDir} {
		resolvedRoot, err := filepath.EvalSymlinks(root)
		if errors.Is(err, os.ErrNotExist) {
			resolvedRoot, err = filepath.Abs(root)
		}
		if err != nil {
			return fmt.Errorf("resolve protected runtime directory: %w", err)
		}
		relative, err := filepath.Rel(resolvedRoot, roster)
		if err != nil {
			return err
		}
		if relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return errors.New("legacy allowlist must be outside protected runtime state")
		}
	}
	return nil
}

func loadGenesisClassification(manifest *Manifest, policy *pqtransport.Policy) (activation.GenesisClassification, error) {
	classification := activation.GenesisClassification{
		FormatVersion: activation.GenesisClassificationVersion,
		Network:       manifest.Network,
		Node:          manifest.Node,
		Channels:      make(map[string]activation.LegacyGenesis),
	}
	if manifest.LegacyAllowlist == "" {
		return classification, nil
	}
	if manifest.verified == nil || manifest.verified.authority == nil {
		return activation.GenesisClassification{}, errors.New("legacy allowlist requires verified protected enrollment")
	}
	raw, err := os.ReadFile(manifest.LegacyAllowlist)
	if err != nil {
		return activation.GenesisClassification{}, fmt.Errorf("read legacy allowlist: %w", err)
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != manifest.LegacyAllowlistDigest {
		return activation.GenesisClassification{}, errors.New("legacy allowlist conflicts with signed manifest digest")
	}
	var roster LegacyGenesisRoster
	if _, err := verify(raw, manifest.verified.authority, LegacyGenesisRosterDomain, &roster); err != nil {
		return activation.GenesisClassification{}, fmt.Errorf("verify legacy allowlist: %w", err)
	}
	if roster.FormatVersion != LegacyGenesisFormatV1 ||
		roster.CutoverID == "" || roster.RosterVersion == 0 ||
		len(roster.Channels) == 0 || roster.Network != manifest.Network || roster.Node != manifest.Node {
		return activation.GenesisClassification{}, errors.New("legacy allowlist conflicts with enrollment identity or cutover")
	}
	bindings, err := policy.Channels()
	if err != nil {
		return activation.GenesisClassification{}, err
	}
	authorityDigest := sha256.Sum256(manifest.verified.authority.Bytes())
	classification.AuthorityDigest = hex.EncodeToString(authorityDigest[:])
	classification.CutoverID = roster.CutoverID
	classification.RosterVersion = roster.RosterVersion
	classification.RosterDigest = manifest.LegacyAllowlistDigest
	for _, entry := range roster.Channels {
		if entry.Class != LegacyGenesisClass {
			return activation.GenesisClassification{}, errors.New("legacy allowlist contains an unapproved classification")
		}
		if entry.Channel == "" {
			return activation.GenesisClassification{}, errors.New("legacy allowlist contains an empty channel")
		}
		if _, exists := classification.Channels[entry.Channel]; exists {
			return activation.GenesisClassification{}, fmt.Errorf("legacy allowlist contains duplicate channel %q", entry.Channel)
		}
		if _, bound := bindings[entry.Channel]; !bound {
			return activation.GenesisClassification{}, fmt.Errorf("legacy allowlist channel %q is not bound to protected policy", entry.Channel)
		}
		if _, err := decodeLegacyHash(entry.GenesisHash); err != nil {
			return activation.GenesisClassification{}, fmt.Errorf("legacy allowlist channel %q genesis: %w", entry.Channel, err)
		}
		if _, err := decodeLegacyHash(entry.CheckpointDigest); err != nil {
			return activation.GenesisClassification{}, fmt.Errorf("legacy allowlist channel %q checkpoint: %w", entry.Channel, err)
		}
		classification.Channels[entry.Channel] = activation.LegacyGenesis{
			Class: LegacyGenesisClass, Network: manifest.Network, Node: manifest.Node,
			Channel: entry.Channel, GenesisHash: entry.GenesisHash,
			CheckpointVersion: entry.CheckpointVersion, CheckpointDigest: entry.CheckpointDigest,
			CutoverID: roster.CutoverID, RosterVersion: roster.RosterVersion,
		}
	}
	return classification, nil
}

func decodeLegacyHash(value string) ([]byte, error) {
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size || hex.EncodeToString(decoded) != value {
		return nil, errors.New("digest must be canonical lowercase SHA-256")
	}
	return decoded, nil
}
