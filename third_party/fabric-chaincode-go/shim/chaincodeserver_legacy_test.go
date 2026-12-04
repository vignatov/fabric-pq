// SPDX-License-Identifier: Apache-2.0

//go:build !go1.27

package shim

import (
	"strings"
	"testing"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
)

func TestLegacyToolchainChaincodeServer(t *testing.T) {
	t.Setenv(pqtls.ProfileEnv, pqtls.ProfileV1)
	server := &ChaincodeServer{}
	if err := server.Start(); err == nil || !strings.Contains(err.Error(), "strict TLS requires Go 1.27") {
		t.Fatalf("strict chaincode server must reject the profile before binding: %v", err)
	}
}
