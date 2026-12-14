// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/hyperledger/fabric-lib-go/common/metrics/disabled"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/common/ledger/blockledger/fileledger"
	coreledger "github.com/hyperledger/fabric/core/ledger"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/enrollment"
	"github.com/hyperledger/fabric/protoutil"
	"google.golang.org/protobuf/proto"
)

func loadSigningKey(path string) (*mldsa.PrivateKey, error) {
	seed, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	return mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
}

func signedDocument(key *mldsa.PrivateKey, domain string, value any) ([]byte, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	sig, err := key.Sign(rand.Reader, append([]byte(domain), payload...), nil)
	if err != nil {
		return nil, err
	}
	return json.Marshal(enrollment.Envelope{Payload: payload, Signature: sig})
}

// provision creates per-node authority material offline. The two raw seeds
// stay with their custodians and never enter the output directory.
func provision(args []string) error {
	flags := flag.NewFlagSet("provision", flag.ContinueOnError)
	channel := flags.String("channel", "", "genesis channel ID")
	network := flags.String("network", "", "managed network ID")
	node := flags.String("node", "", "unique managed node ID")
	role := flags.String("role", "", "peer or orderer")
	genesisPath := flags.String("genesis", "", "protected block zero")
	out := flags.String("out", "", "new output directory on the controller")
	authorityPath := flags.String("authority-seed", "", "private ML-DSA-65 enrollment seed file")
	policyPath := flags.String("policy-seed", "", "private ML-DSA-65 policy seed file")
	services := flags.String("service-credentials", "", "absolute service credential directory on the host")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *channel == "" || *network == "" || *node == "" ||
		(*role != "peer" && *role != "orderer") || *genesisPath == "" || *out == "" ||
		*authorityPath == "" || *policyPath == "" || !filepath.IsAbs(*services) {
		return errors.New("missing provision options (use provision -h)")
	}
	raw, err := os.ReadFile(*genesisPath)
	if err != nil {
		return err
	}
	genesis := &cb.Block{}
	if err := proto.Unmarshal(raw, genesis); err != nil {
		return err
	}
	if genesis.GetHeader() == nil || genesis.GetHeader().GetNumber() != 0 ||
		len(genesis.GetHeader().GetPreviousHash()) != 0 ||
		!bytes.Equal(genesis.GetHeader().GetDataHash(), protoutil.ComputeBlockDataHash(genesis.GetData())) {
		return errors.New("invalid block zero header")
	}
	if err := verifyGenesis(genesis, *channel); err != nil {
		return err
	}
	envelope, err := protoutil.ExtractEnvelope(genesis, 0)
	if err != nil {
		return err
	}
	payload, err := protoutil.UnmarshalPayload(envelope.GetPayload())
	if err != nil {
		return err
	}
	config := &cb.ConfigEnvelope{}
	if err := proto.Unmarshal(payload.GetData(), config); err != nil {
		return err
	}
	if config.GetConfig() == nil || config.GetConfig().GetSequence() != 0 {
		return errors.New("expected genesis config sequence zero")
	}
	configBytes, err := (proto.MarshalOptions{Deterministic: true}).Marshal(config.GetConfig())
	if err != nil {
		return err
	}
	authority, err := loadSigningKey(*authorityPath)
	if err != nil {
		return err
	}
	policy, err := loadSigningKey(*policyPath)
	if err != nil {
		return err
	}
	authorityPub := authority.Public().(*mldsa.PublicKey).Bytes()
	policyPub := policy.Public().(*mldsa.PublicKey).Bytes()
	if bytes.Equal(authorityPub, policyPub) {
		return errors.New("enrollment and policy signing keys must differ")
	}

	manifest := enrollment.Manifest{
		Network: *network, Node: *node, Mode: enrollment.Protected, Generation: 1,
		Profile: pqtransport.ProfileV1, PolicySigner: "/etc/fabric-pq/enrollment/policy.pub",
		PolicySignerDigest: digest(policyPub), StateDir: "/var/lib/fabric-pq/activation",
		ServiceCredentials: *services,
	}
	if *role == "orderer" {
		manifest.Executable = "/opt/fabric-pq/bin/orderer"
		manifest.Arguments = []string{"start"}
		manifest.LedgerDir = "/var/lib/fabric-pq/orderer"
	} else {
		manifest.Executable = "/opt/fabric-pq/bin/peer"
		manifest.Arguments = []string{"node", "start"}
		manifest.LedgerDir = "/var/lib/fabric-pq/peer/ledgersData"
	}
	rawManifest, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	history := enrollment.History{
		Network: *network, Node: *node, Generation: 1,
		ProtectedEver: true, ManifestDigest: digest(rawManifest),
	}
	manifestBytes, err := signedDocument(authority, "fabric-pq/enrollment/v1\x00", manifest)
	if err != nil {
		return err
	}
	historyBytes, err := signedDocument(authority, "fabric-pq/enrollment-history/v1\x00", history)
	if err != nil {
		return err
	}
	if _, err := enrollment.Verify(manifestBytes, historyBytes, authority.Public().(*mldsa.PublicKey)); err != nil {
		return err
	}
	doc := pqtransport.Document{Network: *network, Node: *node, Version: 1, Profile: pqtransport.ProfileV1,
		Channels: map[string]pqtransport.ChannelBinding{*channel: {Sequence: 0, Digest: digest(configBytes)}},
	}
	docBytes, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	sig, err := policy.Sign(rand.Reader, docBytes, nil)
	if err != nil {
		return err
	}
	if err := os.Mkdir(*out, 0o700); err != nil {
		return err
	}
	for _, name := range []string{"enrollment", "activation"} {
		if err := os.Mkdir(filepath.Join(*out, name), 0o700); err != nil {
			return err
		}
	}
	for name, content := range map[string][]byte{
		"authority.pub": authorityPub, "policy.pub": policyPub,
		"manifest.json": manifestBytes, "history.json": historyBytes,
	} {
		if err := os.WriteFile(filepath.Join(*out, "enrollment", name), content, 0o600); err != nil {
			return err
		}
	}
	state := filepath.Join(*out, "activation")
	store, err := activation.OpenStore(state, nil)
	if err != nil {
		return err
	}
	if err := store.Provision(pqtransport.Checkpoint{Version: 1, Digest: sha256.Sum256(docBytes)}, docBytes, sig); err != nil {
		return err
	}
	anchor := hex.EncodeToString(protoutil.BlockHeaderHash(genesis.GetHeader()))
	encoded, err := json.Marshal(anchor)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(state, "genesis-"+digest([]byte(*channel))), encoded, 0o600); err != nil {
		return err
	}
	if *role == "orderer" {
		dir := filepath.Join(*out, "orderer")
		if err := os.Mkdir(dir, 0o700); err != nil {
			return err
		}
		db, err := fileledger.New(dir, coreledger.GoLevelDB, &disabled.Provider{})
		if err != nil {
			return err
		}
		defer db.Close()
		ledger, err := db.GetOrCreate(*channel)
		if err != nil {
			return err
		}
		if err := ledger.Append(genesis); err != nil {
			return err
		}
	}
	fmt.Printf("provisioned channel=%s role=%s node=%s genesis_sha256=%s\n", *channel, *role, *node, anchor)
	return nil
}
