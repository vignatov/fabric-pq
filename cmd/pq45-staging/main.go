// SPDX-License-Identifier: Apache-2.0

// pq45-staging runs controller-side checks against the signed PQ4.5 services.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
	"github.com/hyperledger/fabric-lib-go/bccsp/sw"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	gp "github.com/hyperledger/fabric-protos-go-apiv2/gateway"
	mb "github.com/hyperledger/fabric-protos-go-apiv2/msp"
	ab "github.com/hyperledger/fabric-protos-go-apiv2/orderer"
	raft "github.com/hyperledger/fabric-protos-go-apiv2/orderer/etcdraft"
	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"github.com/hyperledger/fabric/msp"
	"github.com/hyperledger/fabric/protoutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type target struct {
	Role, Address, ServerName, Root, LeafSHA256, MSPID string
}

type inventory struct {
	Channel, MSPID, MSPDir, ClientCert, ClientKey, Gateway string
	Peers, Orderers                                        []target
}

type journal struct {
	file *os.File
}

type record map[string]any

func (j journal) write(entry record) error {
	entry["utc"] = time.Now().UTC().Format(time.RFC3339Nano)
	if err := json.NewEncoder(j.file).Encode(entry); err != nil {
		return err
	}
	return j.file.Sync()
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

type endpoint struct {
	target
	conn *grpc.ClientConn
}

func (e endpoint) receipt(kind string) record {
	return record{"event": kind, "role": e.Role, "endpoint": e.Address,
		"server_name": e.ServerName, "server_leaf_sha256": e.LeafSHA256}
}

type controller struct {
	inventory
	signer       msp.SigningIdentity
	clientDigest [sha256.Size]byte
	endpoints    map[string]endpoint
	log          journal
}

func connect(t target, cert tls.Certificate, j journal) (*grpc.ClientConn, error) {
	root, err := os.ReadFile(t.Root)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pin, pinErr := hex.DecodeString(t.LeafSHA256)
	if !pool.AppendCertsFromPEM(root) || pinErr != nil || len(pin) != sha256.Size || t.ServerName == "" || t.Address == "" {
		return nil, fmt.Errorf("%s requires an endpoint, DNS identity, CA and SHA-256 leaf pin", t.Role)
	}
	cfg, err := pqtls.ClientConfig(&tls.Config{
		RootCAs: pool, ServerName: t.ServerName, Certificates: []tls.Certificate{cert},
		VerifyConnection: func(state tls.ConnectionState) error {
			got := sha256.Sum256(state.VerifiedChains[0][0].Raw)
			if !bytes.Equal(got[:], pin) {
				return fmt.Errorf("%s TLS leaf does not match inventory", t.Role)
			}
			return j.write(record{"event": "strict_tls", "role": t.Role, "endpoint": t.Address,
				"server_leaf_sha256": fmt.Sprintf("%x", got), "client_leaf_sha256": digest(cert.Certificate[0]),
				"version": fmt.Sprintf("%#x", state.Version), "group": state.CurveID.String(),
				"identity": "ML-DSA-65", "resumed": state.DidResume})
		},
	})
	if err != nil {
		return nil, err
	}
	return grpc.NewClient("passthrough:///"+t.Address, grpc.WithTransportCredentials(credentials.NewTLS(cfg)),
		grpc.WithDisableRetry(), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(100*1024*1024)))
}

func openController(path string, j journal) (*controller, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	c := &controller{log: j, endpoints: map[string]endpoint{}}
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&c.inventory); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, errors.New("inventory has trailing data")
	}
	i := c.inventory
	if i.Channel == "" || i.MSPID == "" || len(i.Peers) != 2 || len(i.Orderers) != 3 ||
		i.Peers[0].MSPID == "" || i.Peers[1].MSPID == "" || i.Peers[0].MSPID == i.Peers[1].MSPID ||
		(i.Gateway != i.Peers[0].Role && i.Gateway != i.Peers[1].Role) {
		return nil, errors.New("inventory needs a channel, a client MSP, two peer MSPs, a peer Gateway and three orderers")
	}
	cert, err := tls.LoadX509KeyPair(i.ClientCert, i.ClientKey)
	if err != nil {
		return nil, err
	}
	c.clientDigest = sha256.Sum256(cert.Certificate[0])
	ks, err := sw.NewFileBasedKeyStore(nil, filepath.Join(i.MSPDir, "keystore"), true)
	if err != nil {
		return nil, err
	}
	crypto, err := sw.NewDefaultSecurityLevelWithKeystore(ks)
	if err != nil {
		return nil, err
	}
	local, err := msp.New(&msp.BCCSPNewOpts{Version: msp.MSPv3_0}, crypto)
	if err != nil {
		return nil, err
	}
	config, err := msp.GetLocalMspConfig(i.MSPDir, nil, i.MSPID)
	if err != nil {
		return nil, err
	}
	if err := local.Setup(config); err != nil {
		return nil, err
	}
	c.signer, err = local.GetDefaultSigningIdentity()
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, t := range slices.Concat(i.Peers, i.Orderers) {
		if _, exists := c.endpoints[t.Role]; t.Role == "" || exists || seen[t.Address] {
			c.close()
			return nil, errors.New("role names and service addresses must be distinct")
		}
		conn, err := connect(t, cert, j)
		if err != nil {
			c.close()
			return nil, fmt.Errorf("%s: %w", t.Role, err)
		}
		seen[t.Address] = true
		c.endpoints[t.Role] = endpoint{target: t, conn: conn}
	}
	return c, nil
}

func (c *controller) close() {
	for _, p := range c.endpoints {
		p.conn.Close()
	}
}

func (c *controller) seek(start, stop *ab.SeekPosition, behavior ab.SeekInfo_SeekBehavior) (*cb.Envelope, error) {
	return protoutil.CreateSignedEnvelopeWithTLSBinding(cb.HeaderType_DELIVER_SEEK_INFO, c.Channel, c.signer,
		&ab.SeekInfo{Start: start, Stop: stop, Behavior: behavior}, 0, 0, c.clientDigest[:])
}

func at(number uint64) *ab.SeekPosition {
	return &ab.SeekPosition{Type: &ab.SeekPosition_Specified{Specified: &ab.SeekSpecified{Number: number}}}
}

func (c *controller) proposal(function, key, value string) (*pb.SignedProposal, string, error) {
	creator, err := c.signer.Serialize()
	if err != nil {
		return nil, "", err
	}
	args := [][]byte{[]byte(function), []byte(key)}
	if function == "InitAsset" {
		args = append(args, []byte(value))
	}
	spec := &pb.ChaincodeInvocationSpec{ChaincodeSpec: &pb.ChaincodeSpec{
		ChaincodeId: &pb.ChaincodeID{Name: "b3-assets"}, Input: &pb.ChaincodeInput{Args: args},
	}}
	prop, txid, err := protoutil.CreateChaincodeProposal(cb.HeaderType_ENDORSER_TRANSACTION, c.Channel, spec, creator)
	if err != nil {
		return nil, "", err
	}
	signed, err := protoutil.GetSignedProposal(prop, c.signer)
	return signed, txid, err
}

type commit struct {
	peer      endpoint
	block     uint64
	received  time.Time
	monotonic int64
	err       error
}

func (c *controller) observe(ctx context.Context, peer endpoint, txid string, start uint64) commit {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	result := commit{peer: peer}
	req, err := c.seek(at(start), at(^uint64(0)), ab.SeekInfo_BLOCK_UNTIL_READY)
	if err != nil {
		result.err = err
		return result
	}
	stream, err := pb.NewDeliverClient(peer.conn).DeliverFiltered(ctx)
	if err != nil {
		result.err = err
		return result
	}
	if err := stream.Send(req); err != nil {
		result.err = err
		return result
	}
	for {
		response, err := stream.Recv()
		if err != nil {
			result.err = err
			return result
		}
		block := response.GetFilteredBlock()
		if block == nil || block.GetChannelId() != c.Channel {
			result.err = fmt.Errorf("unexpected filtered Deliver response: %s", response.GetStatus())
			return result
		}
		for _, tx := range block.GetFilteredTransactions() {
			if tx.GetTxid() != txid {
				continue
			}
			result.received, result.block, result.monotonic = time.Now(), block.GetNumber(), monotonicNS()
			if tx.GetTxValidationCode() != pb.TxValidationCode_VALID {
				result.err = fmt.Errorf("validation code: %s", tx.GetTxValidationCode())
			}
			return result
		}
	}
}

func (c *controller) block(ctx context.Context, host endpoint, number uint64) (*cb.Block, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := c.seek(at(number), at(number), ab.SeekInfo_FAIL_IF_NOT_READY)
	if err != nil {
		return nil, err
	}
	type deliver interface{ Send(*cb.Envelope) error }
	var stream deliver
	var recv func() (*cb.Block, cb.Status, error)
	if host.MSPID != "" {
		d, err := pb.NewDeliverClient(host.conn).Deliver(ctx)
		if err != nil {
			return nil, err
		}
		stream = d
		recv = func() (*cb.Block, cb.Status, error) {
			msg, err := d.Recv()
			return msg.GetBlock(), msg.GetStatus(), err
		}
	} else {
		d, err := ab.NewAtomicBroadcastClient(host.conn).Deliver(ctx)
		if err != nil {
			return nil, err
		}
		stream = d
		recv = func() (*cb.Block, cb.Status, error) {
			msg, err := d.Recv()
			return msg.GetBlock(), msg.GetStatus(), err
		}
	}
	if err := stream.Send(req); err != nil {
		return nil, err
	}
	b, code, err := recv()
	if err != nil {
		return nil, err
	}
	if b.GetHeader() == nil || b.GetHeader().GetNumber() != number || b.GetData() == nil {
		return nil, fmt.Errorf("expected block %d from %s, Deliver status %s", number, host.Role, code)
	}
	if !bytes.Equal(b.GetHeader().GetDataHash(), protoutil.ComputeBlockDataHash(b.GetData())) {
		return nil, fmt.Errorf("%s block %d data hash mismatch", host.Role, number)
	}
	return b, nil
}

func verifyTransaction(b *cb.Block, channel, txid string, signed *cb.Envelope, expected []string) error {
	for _, data := range b.GetData().GetData() {
		envelope, err := protoutil.UnmarshalEnvelope(data)
		if err != nil {
			return err
		}
		payload, err := protoutil.UnmarshalPayload(envelope.GetPayload())
		if err != nil {
			return err
		}
		ch, err := protoutil.UnmarshalChannelHeader(payload.GetHeader().GetChannelHeader())
		if err != nil {
			return err
		}
		if ch.GetTxId() != txid {
			continue
		}
		if ch.GetChannelId() != channel || !proto.Equal(envelope, signed) {
			return errors.New("committed envelope differs from signed Gateway envelope")
		}
		tx := &pb.Transaction{}
		if err := proto.Unmarshal(payload.GetData(), tx); err != nil {
			return err
		}
		if len(tx.GetActions()) != 1 {
			return errors.New("expected one chaincode action")
		}
		action := &pb.ChaincodeActionPayload{}
		if err := proto.Unmarshal(tx.GetActions()[0].GetPayload(), action); err != nil {
			return err
		}
		var msps []string
		for _, endorsement := range action.GetAction().GetEndorsements() {
			id := &mb.SerializedIdentity{}
			if err := proto.Unmarshal(endorsement.GetEndorser(), id); err != nil {
				return err
			}
			msps = append(msps, id.GetMspid())
		}
		slices.Sort(msps)
		if !slices.Equal(msps, expected) {
			return fmt.Errorf("endorsement MSPs %v, expected %v", msps, expected)
		}
		return nil
	}
	return errors.New("transaction missing from full peer block")
}

func (c *controller) settle(ctx context.Context, key, value string) (result record, finalErr error) {
	result = record{"event": "settlement", "logical_id": key}
	gateway := gp.NewGatewayClient(c.endpoints[c.Gateway].conn)
	orgs := []string{c.Peers[0].MSPID, c.Peers[1].MSPID}
	slices.Sort(orgs)
	var signed *cb.Envelope
	var txid string
	for attempt := 1; attempt <= 2; attempt++ {
		proposal, id, err := c.proposal("InitAsset", key, value)
		if err != nil {
			return result, err
		}
		txid = id
		result["tx_id"], result["attempts"] = txid, attempt
		if err := c.log.write(record{"event": "endorse_attempt", "logical_id": key, "tx_id": txid, "attempt": attempt}); err != nil {
			return result, err
		}
		call, cancel := context.WithTimeout(ctx, 15*time.Second)
		endorsed, err := gateway.Endorse(call, &gp.EndorseRequest{TransactionId: txid, ChannelId: c.Channel,
			ProposedTransaction: proposal, EndorsingOrganizations: orgs})
		cancel()
		if err != nil {
			if werr := c.log.write(record{"event": "endorse_error", "logical_id": key, "tx_id": txid,
				"error": err.Error(), "code": status.Code(err).String()}); werr != nil {
				return result, werr
			}
			if attempt == 1 && ctx.Err() == nil && (status.Code(err) == codes.Unavailable || status.Code(err) == codes.DeadlineExceeded) {
				continue
			}
			return result, err
		}
		signed = endorsed.GetPreparedTransaction()
		if signed.GetPayload() == nil {
			return result, errors.New("missing prepared transaction")
		}
		signed.Signature, err = c.signer.Sign(signed.GetPayload())
		if err != nil {
			return result, err
		}
		break
	}
	// Snapshot each local ledger height before Submit. Reconnects can then seek
	// from a fixed lower bound, even after the transaction is no longer newest.
	starts := make([]uint64, len(c.Peers))
	for i, t := range c.Peers {
		height, err := c.peerHeight(ctx, c.endpoints[t.Role])
		if err != nil {
			return result, err
		}
		starts[i] = height
	}
	if err := c.log.write(record{"event": "submit_attempt", "logical_id": key, "tx_id": txid,
		"gateway": c.endpoints[c.Gateway].Address}); err != nil {
		return result, err
	}
	commits := make(chan commit, len(c.Peers))
	for i, t := range c.Peers {
		peer, start := c.endpoints[t.Role], starts[i]
		go func() { commits <- c.observeFrom(ctx, peer, txid, start) }()
	}
	submitted := time.Now()
	result["first_submit_utc"] = submitted.UTC().Format(time.RFC3339Nano)
	submitCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	_, submitErr := gateway.Submit(submitCtx, &gp.SubmitRequest{TransactionId: txid, ChannelId: c.Channel, PreparedTransaction: signed})
	cancel()
	if submitErr != nil {
		result["submit_error"] = submitErr.Error()
		result["submit_code"] = status.Code(submitErr).String()
		if err := c.log.write(record{"event": "submit_error", "logical_id": key, "tx_id": txid,
			"error": submitErr.Error(), "code": status.Code(submitErr).String()}); err != nil {
			return result, err
		}
	}
	var observed []commit
	for range c.Peers {
		got := <-commits
		entry := got.peer.receipt("peer_validation")
		entry["logical_id"], entry["tx_id"] = key, txid
		if got.err != nil {
			entry["error"] = got.err.Error()
			finalErr = errors.Join(finalErr, fmt.Errorf("%s: %w", got.peer.Role, got.err))
		} else {
			entry["validation"], entry["block"] = "VALID", got.block
			entry["observed_utc"] = got.received.UTC().Format(time.RFC3339Nano)
			observed = append(observed, got)
		}
		if err := c.log.write(entry); err != nil {
			return result, err
		}
	}
	if finalErr != nil {
		return result, finalErr
	}
	if observed[0].block != observed[1].block {
		return result, errors.New("peers reported different commit blocks")
	}
	valid := observed[0].received
	if observed[1].received.After(valid) {
		valid = observed[1].received
	}
	result["block"], result["endorsement_msps"] = observed[0].block, orgs
	result["valid_observed_utc"] = valid.UTC().Format(time.RFC3339Nano)
	result["valid_observed_monotonic_ns"] = max(observed[0].monotonic, observed[1].monotonic)
	result["submit_to_valid_ms"] = float64(valid.Sub(submitted)) / float64(time.Millisecond)
	var hash string
	for _, got := range observed {
		b, err := c.block(ctx, got.peer, got.block)
		if err != nil {
			return result, err
		}
		if err := verifyTransaction(b, c.Channel, txid, signed, orgs); err != nil {
			return result, fmt.Errorf("%s: %w", got.peer.Role, err)
		}
		h := hex.EncodeToString(protoutil.BlockHeaderHash(b.GetHeader()))
		if hash != "" && hash != h {
			return result, errors.New("peer block headers differ")
		}
		hash = h
		query, _, err := c.proposal("Get", key, "")
		if err != nil {
			return result, err
		}
		response, err := pb.NewEndorserClient(got.peer.conn).ProcessProposal(ctx, query)
		if err != nil {
			return result, err
		}
		if response.GetResponse().GetStatus() != 200 || string(response.GetResponse().GetPayload()) != value {
			return result, fmt.Errorf("%s returned unexpected asset state (status %d)", got.peer.Role, response.GetResponse().GetStatus())
		}
		entry := got.peer.receipt("peer_asset")
		entry["logical_id"], entry["tx_id"], entry["block"] = key, txid, got.block
		entry["header_sha256"], entry["value_sha256"] = hash, digest([]byte(value))
		if err := c.log.write(entry); err != nil {
			return result, err
		}
	}
	result["header_sha256"] = hash
	return result, nil
}

func (c *controller) peerHeight(ctx context.Context, peer endpoint) (uint64, error) {
	creator, err := c.signer.Serialize()
	if err != nil {
		return 0, err
	}
	spec := &pb.ChaincodeInvocationSpec{ChaincodeSpec: &pb.ChaincodeSpec{
		ChaincodeId: &pb.ChaincodeID{Name: "qscc"},
		Input:       &pb.ChaincodeInput{Args: [][]byte{[]byte("GetChainInfo"), []byte(c.Channel)}},
	}}
	p, _, err := protoutil.CreateChaincodeProposal(cb.HeaderType_ENDORSER_TRANSACTION, c.Channel, spec, creator)
	if err != nil {
		return 0, err
	}
	signed, err := protoutil.GetSignedProposal(p, c.signer)
	if err != nil {
		return 0, err
	}
	resp, err := pb.NewEndorserClient(peer.conn).ProcessProposal(ctx, signed)
	if err != nil {
		return 0, err
	}
	if resp.GetResponse().GetStatus() != 200 {
		return 0, fmt.Errorf("%s GetChainInfo status %d", peer.Role, resp.GetResponse().GetStatus())
	}
	info := &cb.BlockchainInfo{}
	if err := proto.Unmarshal(resp.GetResponse().GetPayload(), info); err != nil {
		return 0, err
	}
	return info.GetHeight(), nil
}

func (c *controller) observeFrom(ctx context.Context, peer endpoint, txid string, start uint64) commit {
	for {
		got := c.observe(ctx, peer, txid, start)
		if ctx.Err() != nil || status.Code(got.err) != codes.Unavailable {
			return got
		}
		entry := peer.receipt("commit_observation_retry")
		entry["tx_id"], entry["error"] = txid, got.err.Error()
		if err := c.log.write(entry); err != nil {
			return commit{peer: peer, err: err}
		}
		select {
		case <-ctx.Done():
			return commit{peer: peer, err: ctx.Err()}
		case <-time.After(time.Second):
		}
	}
}

func verifyGenesis(block *cb.Block, channel string) error {
	envelope, err := protoutil.ExtractEnvelope(block, 0)
	if err != nil {
		return err
	}
	payload, err := protoutil.UnmarshalPayload(envelope.GetPayload())
	if err != nil {
		return err
	}
	header, err := protoutil.UnmarshalChannelHeader(payload.GetHeader().GetChannelHeader())
	if err != nil {
		return err
	}
	if header.GetChannelId() != channel || cb.HeaderType(header.GetType()) != cb.HeaderType_CONFIG {
		return errors.New("unexpected genesis channel or type")
	}
	config := &cb.ConfigEnvelope{}
	if err := proto.Unmarshal(payload.GetData(), config); err != nil {
		return err
	}
	group := config.GetConfig().GetChannelGroup()
	caps := &cb.Capabilities{}
	if err := proto.Unmarshal(group.GetValues()["Capabilities"].GetValue(), caps); err != nil {
		return err
	}
	if _, ok := caps.GetCapabilities()["PactwayPQTransportV1"]; !ok {
		return errors.New("genesis missing PactwayPQTransportV1")
	}
	consensus := &ab.ConsensusType{}
	if err := proto.Unmarshal(group.GetGroups()["Orderer"].GetValues()["ConsensusType"].GetValue(), consensus); err != nil {
		return err
	}
	metadata := &raft.ConfigMetadata{}
	if err := proto.Unmarshal(consensus.GetMetadata(), metadata); err != nil {
		return err
	}
	if consensus.GetType() != "etcdraft" || len(metadata.GetConsenters()) != 3 {
		return errors.New("genesis does not contain three Raft consenters")
	}
	return nil
}

func (c *controller) compareBlocks(ctx context.Context, roles, numbers string) ([]record, error) {
	var receipts []record
	for _, n := range strings.Split(numbers, ",") {
		number, err := strconv.ParseUint(n, 10, 64)
		if err != nil {
			return nil, err
		}
		var first *cb.Block
		seen := map[string]bool{}
		for _, role := range strings.Split(roles, ",") {
			host, ok := c.endpoints[role]
			if !ok || seen[role] {
				return nil, fmt.Errorf("target %q is unknown or repeated", role)
			}
			seen[role] = true
			b, err := c.block(ctx, host, number)
			if err != nil {
				return nil, fmt.Errorf("%s block %d: %w", role, number, err)
			}
			if number == 0 {
				if err := verifyGenesis(b, c.Channel); err != nil {
					return nil, err
				}
			}
			hash := protoutil.BlockHeaderHash(b.GetHeader())
			hashes := make([]string, 0, len(b.GetData().GetData()))
			for _, envelope := range b.GetData().GetData() {
				hashes = append(hashes, digest(envelope))
			}
			entry := host.receipt("block")
			entry["block"], entry["header_sha256"], entry["ordered_envelope_sha256"] = number, hex.EncodeToString(hash), hashes
			if err := c.log.write(entry); err != nil {
				return nil, err
			}
			receipts = append(receipts, entry)
			if first == nil {
				first = b
				continue
			}
			if !bytes.Equal(protoutil.BlockHeaderHash(first.GetHeader()), hash) || !proto.Equal(first.GetData(), b.GetData()) {
				return nil, fmt.Errorf("%s block %d differs in header or ordered transaction data", role, number)
			}
		}
	}
	return receipts, nil
}

func run(args []string) error {
	if len(args) > 0 && args[0] == "provision" {
		return provision(args[1:])
	}
	if len(args) == 0 || (args[0] != "settle" && args[0] != "blocks") {
		return errors.New("usage: pq45-staging (provision|settle|blocks) -h")
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	path := flags.String("inventory", "", "private controller inventory JSON")
	jpath := flags.String("journal", "", "restricted append-only evidence JSONL file")
	timeout := flags.Duration("timeout", 60*time.Second, "total command deadline")
	key := flags.String("key", "", "unique logical settlement ID")
	value := flags.String("value", "", "expected synthetic fixture value")
	phase := flags.String("phase", "", "baseline, outage or post-rejoin")
	roles := flags.String("roles", "", "comma-separated target roles for direct block reads")
	numbers := flags.String("numbers", "", "comma-separated block numbers")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 0 || *path == "" || *jpath == "" || *timeout <= 0 ||
		(args[0] == "settle" && (*key == "" || *value == "" ||
			(*phase != "baseline" && *phase != "outage" && *phase != "post-rejoin") || *timeout > 60*time.Second)) ||
		(args[0] == "blocks" && (*roles == "" || *numbers == "")) {
		return errors.New("invalid command arguments (use -h for options)")
	}
	file, err := os.OpenFile(*jpath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	j := journal{file}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	var result record
	c, err := openController(*path, j)
	if args[0] == "settle" {
		result = record{"event": "settlement", "logical_id": *key}
		if err == nil {
			defer c.close()
			result, err = c.settle(ctx, *key, *value)
		}
		result["phase"] = *phase
	} else {
		result = record{"event": "block_check", "roles": *roles, "numbers": *numbers}
		if err == nil {
			defer c.close()
			var receipts []record
			receipts, err = c.compareBlocks(ctx, *roles, *numbers)
			if err == nil {
				result["blocks"] = receipts
			}
		}
	}
	result["status"] = "PASS"
	if err != nil {
		result["status"], result["error"] = "FAIL", err.Error()
		result["timeout"] = errors.Is(ctx.Err(), context.DeadlineExceeded) || status.Code(err) == codes.DeadlineExceeded
	}
	if jerr := j.write(result); jerr != nil {
		return errors.Join(err, jerr)
	}
	if outputErr := json.NewEncoder(os.Stdout).Encode(result); outputErr != nil {
		return errors.Join(err, outputErr)
	}
	return err
}

func main() {
	if err := run(os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
