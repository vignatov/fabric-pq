// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"errors"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/core/ledger"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/hyperledger/fabric/protoutil"
	"google.golang.org/protobuf/proto"
)

// baselineTransportRecheck binds a staged baseline publication to the actual
// committed configuration block and world state. It must be called only after
// native commit and repeated immediately before publishing shared trust.
func baselineTransportRecheck(l ledger.PeerLedger, block *cb.Block, bundle *channelconfig.Bundle) (func() error, error) {
	if l == nil || block == nil || block.GetHeader() == nil || bundle == nil || bundle.ConfigtxValidator() == nil || bundle.ConfigtxValidator().ConfigProto() == nil {
		return nil, errors.New("baseline transport recheck requires a committed block and bundle")
	}
	expectedBlock := proto.CloneOf(block)
	expectedConfig := proto.CloneOf(bundle.ConfigtxValidator().ConfigProto())
	envelope, err := protoutil.ExtractEnvelope(expectedBlock, 0)
	if err != nil {
		return nil, err
	}
	configEnvelope := &cb.ConfigEnvelope{}
	header, err := protoutil.UnmarshalEnvelopeOfType(envelope, cb.HeaderType_CONFIG, configEnvelope)
	if err != nil {
		return nil, err
	}
	if header.GetChannelId() != bundle.ConfigtxValidator().ChannelID() || !proto.Equal(configEnvelope.GetConfig(), expectedConfig) {
		return nil, errors.New("baseline bundle conflicts with committed configuration block")
	}
	return func() error {
		committed, err := ConfigBlockFromLedger(l)
		if err != nil {
			return err
		}
		if !proto.Equal(committed, expectedBlock) {
			return errors.New("baseline committed configuration block changed")
		}
		state, err := RetrievePersistedChannelConfig(l)
		if err != nil {
			return err
		}
		if !proto.Equal(state, expectedConfig) {
			return errors.New("baseline world state conflicts with committed configuration")
		}
		return nil
	}, nil
}

// prepareBaselineTransport privately stages roots from a committed baseline
// bundle. The returned publisher rechecks the ledger before installing them.
func (p *Peer) prepareBaselineTransport(bundle *channelconfig.Bundle, recheck, retireListener func() error) (func() error, error) {
	if p == nil || bundle == nil || recheck == nil {
		return nil, errors.New("baseline transport preparation requires a bundle and ledger recheck")
	}
	var roots *comm.TrustedRootsSnapshot
	if p.ServerConfig.SecOpts.UseTLS {
		var err error
		roots, err = comm.PrepareTrustedRootsForChain(bundle)
		if err != nil {
			return nil, err
		}
	}
	return func() error {
		if err := recheck(); err != nil {
			return err
		}
		if roots != nil {
			p.tlsRootsLock.Lock()
			defer p.tlsRootsLock.Unlock()
			publish, err := p.prepareTrustedRootsPublicationLocked(roots, retireListener)
			if err != nil {
				return err
			}
			return publish()
		}
		return nil
	}, nil
}
