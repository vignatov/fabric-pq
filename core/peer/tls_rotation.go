// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"crypto/tls"
	"errors"

	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
)

// RotateTLSIdentity publishes validated local identities through the same worker
// and shared admission fence used for authenticated channel updates.
func (p *Peer) RotateTLSIdentity(server, client tls.Certificate, publishClient func(), fences ...activation.TransportFence) error {
	if p.transportWorker == nil || publishClient == nil {
		return errors.New("TLS rotation requires a managed peer transport worker")
	}
	if err := pqtransport.CheckCertificate(&server); err != nil {
		return err
	}
	if err := pqtransport.CheckCertificate(&client); err != nil {
		return err
	}
	publish := func() error {
		if err := p.server.SetServerCertificate(server); err != nil {
			return err
		}
		p.CredentialSupport.SetClientCertificate(client)
		publishClient()
		return nil
	}
	job := peerTransportJob{
		localTLS: true,
		baseline: func(func() error) (func() error, error) {
			return func() error { return nil }, nil
		},
		baselineAfter: publish,
		extraFences:   fences,
	}
	handoff, err := p.transportWorker.reserve(job, true)
	if err != nil {
		return err
	}
	return handoff()
}
