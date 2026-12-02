// SPDX-License-Identifier: Apache-2.0

package externalbuilder_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/pqtls"
	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric/core/container/ccintf"
	"github.com/hyperledger/fabric/core/container/externalbuilder"
	"github.com/stretchr/testify/require"
)

func TestPQ40B2BuilderStrictTLSProfile(t *testing.T) {
	builderDir, buildDir := t.TempDir(), t.TempDir()
	bin := filepath.Join(builderDir, "bin")
	require.NoError(t, os.Mkdir(bin, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(bin, "run"), []byte(
		"#!/bin/sh\nset -eu\nprintf '%s' \"$FABRIC_PQ_TLS_PROFILE\" > \"$1/profile\"\ncp \"$2/chaincode.json\" \"$1/config.json\"\n"), 0o700))
	// The managed profile takes precedence over a propagated host setting.
	t.Setenv(pqtls.ProfileEnv, "unexpected")
	builder := &externalbuilder.Builder{
		Logger: flogging.MustGetLogger("externalbuilder.test"), Location: builderDir,
		PropagateEnvironment: []string{pqtls.ProfileEnv},
	}
	session, err := builder.Run("test", buildDir, &ccintf.PeerConnection{
		Address: "peer:7052", TLSConfig: &ccintf.TLSConfig{Profile: pqtls.ProfileV1},
	})
	require.NoError(t, err)
	require.NoError(t, session.Wait())
	profile, err := os.ReadFile(filepath.Join(buildDir, "profile"))
	require.NoError(t, err)
	require.Equal(t, pqtls.ProfileV1, string(profile))
	payload, err := os.ReadFile(filepath.Join(buildDir, "config.json"))
	require.NoError(t, err)
	var config struct {
		TLSProfile string `json:"tls_profile"`
	}
	require.NoError(t, json.Unmarshal(payload, &config))
	require.Equal(t, pqtls.ProfileV1, config.TLSProfile)
}
