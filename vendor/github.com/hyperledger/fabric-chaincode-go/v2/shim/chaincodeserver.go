// Copyright the Hyperledger Fabric contributors. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package shim

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"

	"github.com/hyperledger/fabric-chaincode-go/v2/shim/internal"
	"github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	grpcpeer "google.golang.org/grpc/peer"
)

// TLSProperties passed to ChaincodeServer
type TLSProperties struct {
	// Disabled forces default to be TLS enabled
	Disabled bool
	Key      []byte
	Cert     []byte
	// ClientCACerts set if connecting peer should be verified
	ClientCACerts []byte
}

// ChaincodeServer encapsulates basic properties needed for a chaincode server
type ChaincodeServer struct {
	// CCID should match chaincode's package name on peer
	CCID string
	// Addesss is the listen address of the chaincode server
	Address string
	// CC is the chaincode that handles Init and Invoke
	CC Chaincode
	// TLSProps is the TLS properties passed to chaincode server
	TLSProps TLSProperties
	// KaOpts keepalive options, sensible defaults provided if nil
	KaOpts *keepalive.ServerParameters
}

// Connect the bidi stream entry point called by chaincode to register with the Peer.
func (cs *ChaincodeServer) Connect(stream peer.Chaincode_ConnectServer) error {
	if remote, ok := grpcpeer.FromContext(stream.Context()); ok {
		if info, ok := remote.AuthInfo.(credentials.TLSInfo); ok &&
			pqtls.CheckConnection(info.State) == nil && len(info.State.VerifiedChains) > 0 &&
			pqtls.CheckIdentity(info.State.VerifiedChains[0][0]) == nil {
			log.Printf("CCAAS Connect package=%s local=%s remote=%s client_leaf=%x version=%#x group=%v resumed=%t",
				cs.CCID, remote.LocalAddr, remote.Addr, sha256.Sum256(info.State.VerifiedChains[0][0].Raw),
				info.State.Version, info.State.CurveID, info.State.DidResume)
			defer log.Printf("CCAAS Disconnect package=%s local=%s remote=%s", cs.CCID, remote.LocalAddr, remote.Addr)
		}
	}
	return chatWithPeer(cs.CCID, stream, cs.CC)
}

// Start the server
func (cs *ChaincodeServer) Start() error {
	return cs.start(nil)
}

// StartWithClientIdentity starts a strict server and additionally requires the
// verified client leaf to match the deployment's SHA-256 certificate digest.
func (cs *ChaincodeServer) StartWithClientIdentity(expected [sha256.Size]byte) error {
	if expected == ([sha256.Size]byte{}) {
		return errors.New("missing strict chaincode peer certificate digest")
	}
	return cs.start(&expected)
}

func (cs *ChaincodeServer) start(expected *[sha256.Size]byte) error {
	strict, err := pqtls.RequiredByEnvironment()
	if err != nil {
		return err
	}
	if expected != nil && !strict {
		return errors.New("chaincode peer identity pin requires strict TLS")
	}
	if strict && (cs.TLSProps.Disabled || len(cs.TLSProps.ClientCACerts) == 0) {
		return errors.New("strict chaincode server requires TLS and client trust anchors")
	}
	if cs.CCID == "" {
		return errors.New("ccid must be specified")
	}

	if cs.Address == "" {
		return errors.New("address must be specified")
	}

	if cs.CC == nil {
		return errors.New("chaincode must be specified")
	}

	var tlsCfg *tls.Config
	if !cs.TLSProps.Disabled {
		tlsCfg, err = internal.LoadTLSConfig(true, cs.TLSProps.Key, cs.TLSProps.Cert, cs.TLSProps.ClientCACerts)
		if err != nil {
			return err
		}
	}

	if strict {
		if err := pqtls.CheckLocalCertificate(&tlsCfg.Certificates[0], x509.ExtKeyUsageServerAuth); err != nil {
			return err
		}
		if expected != nil {
			tlsCfg.VerifyConnection = func(state tls.ConnectionState) error {
				if len(state.VerifiedChains) == 0 || sha256.Sum256(state.VerifiedChains[0][0].Raw) != *expected {
					return errors.New("unexpected chaincode peer certificate")
				}
				return nil
			}
		}
		tlsCfg, err = pqtls.ServerConfig(tlsCfg)
		if err != nil {
			return err
		}
	}

	// create listener and grpc server
	server, err := internal.NewServer(cs.Address, tlsCfg, cs.KaOpts)
	if err != nil {
		return err
	}

	// register the server with grpc ...
	peer.RegisterChaincodeServer(server.Server, cs)

	// ... and start
	return server.Start()
}
