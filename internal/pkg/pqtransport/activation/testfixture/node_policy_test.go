// SPDX-License-Identifier: Apache-2.0

package testfixture

import (
	"crypto/mldsa"
	"crypto/sha256"
	"testing"

	"github.com/hyperledger/fabric/internal/pkg/pqtransport"
	"github.com/stretchr/testify/require"
)

func TestNodeSpecificAuthorizationDoesNotCrossNodes(t *testing.T) {
	fixture := New(t)
	base := Config(t, Genesis(t))
	next := fixture.Update(t, base).GetConfig()
	previous := document(t, 1, base)
	previous.Node = "orderer-a"
	payload, signature := fixture.sign(t, previous)
	key := fixture.key.Public().(*mldsa.PublicKey)
	policy, err := pqtransport.Authenticate(payload, signature, key,
		&pqtransport.Checkpoint{Version: 1, Digest: sha256.Sum256(payload)}, Network, "orderer-a")
	require.NoError(t, err)
	correct := fixture.AuthorizeForNode(t, 1, base, next, "orderer-a")
	_, err = pqtransport.VerifyOperatorTransition(policy, correct.Transition, correct.TransitionSignature, correct.Policy, correct.PolicySignature, key, next)
	require.NoError(t, err)
	wrong := fixture.AuthorizeForNode(t, 1, base, next, "orderer-b")
	_, err = pqtransport.VerifyOperatorTransition(policy, wrong.Transition, wrong.TransitionSignature, wrong.Policy, wrong.PolicySignature, key, next)
	require.Error(t, err)
}
