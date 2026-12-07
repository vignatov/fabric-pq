/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package main

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
	"github.com/hyperledger/fabric-chaincode-go/v2/shim"
	pb "github.com/hyperledger/fabric-protos-go-apiv2/peer"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/servicecred"
)

func main() {
	chaincodeID := os.Getenv("CHAINCODE_ID")
	if chaincodeID == "" {
		log.Fatal("CHAINCODE_ID is required")
	}
	address := os.Getenv("CHAINCODE_SERVER_ADDRESS")
	if address == "" {
		log.Fatal("CHAINCODE_SERVER_ADDRESS is required")
	}

	server := &shim.ChaincodeServer{
		CCID:    chaincodeID,
		Address: address,
		CC:      assetChaincode{},
		TLSProps: shim.TLSProperties{
			Disabled: true,
		},
	}
	strict, err := pqtls.RequiredByEnvironment()
	if err != nil {
		log.Fatal(err)
	}
	provisioned := os.Getenv("FABRIC_PQ_SERVICE_CREDENTIALS")
	if strict || provisioned != "" {
		if !strict || provisioned == "" {
			log.Fatal("managed CCAAS requires strict TLS and a private service credential directory")
		}
		if dir := os.Getenv("PQ40B4_TEST_INVOCATION_DIR"); dir != "" {
			server.CC = heldAssetInvocation{dir: dir}
		}
		if err := startStrictCCAAS(server, provisioned); err != nil {
			log.Fatalf("start strict CCAAS: %v", err)
		}
		return
	}
	if err := server.Start(); err != nil {
		log.Fatalf("start chaincode server: %v", err)
	}
}

// heldAssetInvocation lets the B.4 process test observe a real invocation
// after simulation and before the shim can send its completion.
type heldAssetInvocation struct {
	assetChaincode
	dir string
}

func (c heldAssetInvocation) Invoke(stub shim.ChaincodeStubInterface) *pb.Response {
	function, args := stub.GetFunctionAndParameters()
	result := c.assetChaincode.Invoke(stub)
	if result.GetStatus() != shim.OK || function != "InitAsset" || len(args) == 0 || args[0] != "b4-retired-invocation" {
		return result
	}
	txID := []byte(stub.GetTxID())
	if err := os.WriteFile(filepath.Join(c.dir, "entered"), txID, 0o600); err != nil {
		return shim.Error(err.Error())
	}
	timeout := time.NewTimer(30 * time.Second)
	defer timeout.Stop()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-timeout.C:
			return shim.Error("B.4 test never released the invocation")
		case <-ticker.C:
			release, err := os.ReadFile(filepath.Join(c.dir, "release"))
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil || string(release) != string(txID) {
				return shim.Error("invalid B.4 invocation release")
			}
			if err := os.WriteFile(filepath.Join(c.dir, "returning"), txID, 0o600); err != nil {
				return shim.Error(err.Error())
			}
			return result
		}
	}
}

func startStrictCCAAS(server *shim.ChaincodeServer, path string) error {
	dir, err := servicecred.OpenActive(path)
	if err != nil {
		return err
	}
	credentials, err := dir.LoadServer()
	dir.Close()
	if err != nil {
		return err
	}
	if len(credentials.ClientLeaves) != 1 {
		return errors.New("strict CCAAS requires exactly one provisioned peer identity")
	}
	server.TLSProps = shim.TLSProperties{
		Cert: credentials.CertificatePEM, Key: credentials.KeyPEM, ClientCACerts: credentials.ClientRootsPEM,
	}
	for peer := range credentials.ClientLeaves {
		return server.StartWithClientIdentity(peer)
	}
	return errors.New("missing CCAAS peer identity")
}
