/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package extcc

import (
	"context"
	"crypto/sha256"
	"sync"

	"github.com/hyperledger/fabric-lib-go/common/flogging"
	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"github.com/hyperledger/fabric/core/container/ccintf"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/pkg/errors"
	"google.golang.org/grpc"
)

var extccLogger = flogging.MustGetLogger("extcc")

// StreamHandler handles the `Chaincode` gRPC service with peer as client
type StreamHandler interface {
	HandleChaincodeStream(stream ccintf.ChaincodeStream) error
}

type ExternalChaincodeRuntime struct {
	TransportPolicy *pqtransport.Policy
	Managed         *ManagedTransports
}

type externalStream struct {
	pb.Chaincode_ConnectClient
	abort     func()
	packageID string
}

func (s *externalStream) Abort() { s.abort() }

func (s *externalStream) ManagedPackageID() string { return s.packageID }

// createConnection - standard grpc client creating using ClientConfig info (surprised there isn't
// a helper method for this)
func (i *ExternalChaincodeRuntime) createConnection(ccid string, ccinfo *ccintf.ChaincodeServerInfo) (*grpc.ClientConn, error) {
	config := ccinfo.ClientConfig
	if i.TransportPolicy != nil || ccinfo.Managed {
		return nil, errors.New("managed CCAAS connections must acquire the transport fence")
	}
	conn, err := config.Dial(ccinfo.Address)
	if err != nil {
		return nil, errors.WithMessagef(err, "error creating grpc connection to %s", ccinfo.Address)
	}

	extccLogger.Debugf("Created external chaincode connection: %s", ccid)

	return conn, nil
}

func (i *ExternalChaincodeRuntime) Stream(ccid string, ccinfo *ccintf.ChaincodeServerInfo, sHandler StreamHandler) error {
	extccLogger.Debugf("Starting external chaincode connection: %s", ccid)
	var conn *grpc.ClientConn
	var err error
	ctx := context.Background()
	packageID := ""
	if i.TransportPolicy != nil || ccinfo.Managed {
		if i.Managed == nil || i.TransportPolicy == nil {
			return errors.New("missing authenticated CCAAS transport policy or provisioning")
		}
		credential, generation, release, err := i.Managed.acquire(ccid)
		if err != nil {
			return err
		}
		defer release()
		config, err := credential.configure(i.TransportPolicy, ccinfo)
		if err != nil {
			return err
		}
		ctx, packageID = generation, ccid
		conn, err = config.DialContext(ctx, credential.address)
		if err != nil {
			return errors.WithMessage(err, "strict CCAAS handshake failed")
		}
		extccLogger.Debugf("Verified managed CCAAS connection package=%s address=%s server_leaf=%x client_leaf=%x",
			ccid, credential.address, credential.serverLeaf, sha256.Sum256(credential.client.Certificate[0]))
	} else {
		conn, err = i.createConnection(ccid, ccinfo)
	}
	if err != nil {
		return errors.WithMessagef(err, "error cannot create connection for %s", ccid)
	}

	closeConnection := sync.OnceFunc(func() { _ = conn.Close() })
	defer closeConnection()
	stopRetirement := context.AfterFunc(ctx, closeConnection)
	defer stopRetirement()
	if err := ctx.Err(); err != nil {
		return err
	}

	// create the client and start streaming
	client := pb.NewChaincodeClient(conn)

	stream, err := client.Connect(ctx)
	if err != nil {
		return errors.WithMessagef(err, "error creating grpc client connection to %s", ccid)
	}

	// peer as client has to initiate the stream. Rest of the process is unchanged
	if err := sHandler.HandleChaincodeStream(&externalStream{Chaincode_ConnectClient: stream, abort: closeConnection, packageID: packageID}); err != nil {
		return errors.WithMessagef(err, "error handling chaincode stream for %s", ccid)
	}

	extccLogger.Debugf("External chaincode %s client exited", ccid)

	return nil
}
