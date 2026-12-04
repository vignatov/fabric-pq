/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package main

import (
	"errors"
	"log"
	"os"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
	"github.com/hyperledger/fabric-chaincode-go/v2/shim"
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
		if err := startStrictCCAAS(server, provisioned); err != nil {
			log.Fatalf("start strict CCAAS: %v", err)
		}
		return
	}
	if err := server.Start(); err != nil {
		log.Fatalf("start chaincode server: %v", err)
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
