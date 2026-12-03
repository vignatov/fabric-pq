// SPDX-License-Identifier: Apache-2.0

//go:build !go1.27

package internal

import (
	"os"
	"strings"
	"testing"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
)

func TestLegacyToolchainTLSProfile(t *testing.T) {
	t.Setenv("CORE_PEER_TLS_ENABLED", "false")
	t.Setenv("CORE_CHAINCODE_ID_NAME", "legacy:1")
	t.Setenv(pqtls.ProfileEnv, "")
	if err := os.Unsetenv(pqtls.ProfileEnv); err != nil {
		t.Fatal(err)
	}

	config, err := LoadConfig()
	if err != nil || config.ChaincodeName != "legacy:1" || config.TLS != nil {
		t.Fatalf("load baseline configuration: %+v, %v", config, err)
	}

	// Selecting strict TLS must fail before the shim reads credentials.
	t.Setenv("CORE_PEER_TLS_ENABLED", "true")
	t.Setenv(pqtls.ProfileEnv, pqtls.ProfileV1)
	config, err = LoadConfig()
	if err == nil || !strings.Contains(err.Error(), "strict TLS requires Go 1.27 or newer") || config.TLS != nil {
		t.Fatalf("load strict configuration on a legacy toolchain: %+v, %v", config, err)
	}

	t.Setenv(pqtls.ProfileEnv, "")
	_, err = LoadConfig()
	if err == nil || !strings.Contains(err.Error(), "unsupported "+pqtls.ProfileEnv) {
		t.Fatalf("load explicitly empty profile: %v", err)
	}
}
