//go:build linux

// SPDX-License-Identifier: Apache-2.0

package peer

import (
	"testing"
	"time"

	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/common/crypto/tlsgen"
	"github.com/hyperledger/fabric/internal/pkg/comm"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation/testfixture"
	"github.com/stretchr/testify/require"
)

func TestPrepareProtectedTransportStagesRetirementAndPublication(t *testing.T) {
	fixture := testfixture.New(t)
	genesis := testfixture.Genesis(t)
	bundle, err := channelconfig.NewBundle(testfixture.ChannelID, testfixture.Config(t, genesis), fixture.Crypto)
	require.NoError(t, err)
	controller := &activation.Channel{ID: testfixture.ChannelID}
	p := &Peer{}
	var events []string
	stage := func(*channelconfig.Bundle) (ProtectedConfigPublication, error) {
		return ProtectedConfigPublication{
			Retire: func() error {
				require.True(t, p.protectedStagesLock.TryLock(), "retirement must not hold the registration lock")
				p.protectedStagesLock.Unlock()
				events = append(events, "retire")
				return nil
			},
			Publish: func() { events = append(events, "publish") },
		}, nil
	}
	require.NoError(t, p.AddProtectedConfigStage(stage))
	retire, publish, err := p.prepareProtectedTransport(controller, bundle)
	require.NoError(t, err)
	require.Empty(t, events)
	require.NoError(t, retire())
	require.Equal(t, []string{"retire"}, events)
	release, err := publish(bundle)
	require.NoError(t, err)
	require.Equal(t, []string{"retire", "publish"}, events)
	require.False(t, p.protectedStagesLock.TryLock(), "registration must remain reserved until reopening")
	release()
	release()
	require.True(t, p.protectedStagesLock.TryLock())
	p.protectedStagesLock.Unlock()

	_, publish, err = p.prepareProtectedTransport(controller, bundle)
	require.NoError(t, err)
	changed := testfixture.Config(t, genesis)
	changed.Sequence++
	changedBundle, err := channelconfig.NewBundle(testfixture.ChannelID, changed, fixture.Crypto)
	require.NoError(t, err)
	_, err = publish(changedBundle)
	require.ErrorContains(t, err, "bundle changed")
	require.NoError(t, p.AddProtectedConfigStage(stage))
	_, err = publish(bundle)
	require.ErrorContains(t, err, "consumers changed")
	require.True(t, p.protectedStagesLock.TryLock(), "rejected publication must release its registration lock")
	p.protectedStagesLock.Unlock()
	_, _, err = p.prepareProtectedTransport(&activation.Channel{ID: "another-channel"}, bundle)
	require.ErrorContains(t, err, "authenticated bundle")
}

func TestPrepareProtectedTransportDoesNotPublishOnTLSFailure(t *testing.T) {
	fixture := testfixture.New(t)
	genesis := testfixture.Genesis(t)
	bundle, err := channelconfig.NewBundle(testfixture.ChannelID, testfixture.Config(t, genesis), fixture.Crypto)
	require.NoError(t, err)
	ca, err := tlsgen.NewCA()
	require.NoError(t, err)
	pair, err := ca.NewServerCertKeyPair("127.0.0.1")
	require.NoError(t, err)
	config := comm.ServerConfig{SecOpts: comm.SecureOptions{UseTLS: true, Certificate: pair.Cert, Key: pair.Key}}
	server, err := comm.NewGRPCServer("127.0.0.1:0", config)
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Listener().Close() })
	p := &Peer{ServerConfig: config, CredentialSupport: comm.NewCredentialSupport(), server: server}
	p.ServerConfig.SecOpts.ClientRootCAs = [][]byte{[]byte("invalid PEM")}
	published := false
	require.NoError(t, p.AddProtectedConfigStage(func(*channelconfig.Bundle) (ProtectedConfigPublication, error) {
		return ProtectedConfigPublication{Publish: func() { published = true }}, nil
	}))
	retire, publish, err := p.prepareProtectedTransport(&activation.Channel{ID: testfixture.ChannelID}, bundle)
	require.NoError(t, err)
	require.NoError(t, retire())
	_, err = publish(bundle)
	require.Error(t, err)
	require.False(t, published)
	require.Empty(t, p.CredentialSupport.AppRootCAsByChain())
	require.True(t, p.protectedStagesLock.TryLock())
	p.protectedStagesLock.Unlock()
	p.ServerConfig.SecOpts.ClientRootCAs = nil
	release, err := publish(bundle)
	require.NoError(t, err)
	require.True(t, published)
	require.NotEmpty(t, p.CredentialSupport.AppRootCAsByChain())
	release()
}

func TestPrepareProtectedLifecyclePublishesServingBundleAfterRetirement(t *testing.T) {
	fixture := testfixture.New(t)
	genesis := testfixture.Genesis(t)
	bundle, err := channelconfig.NewBundle(testfixture.ChannelID, testfixture.Config(t, genesis), fixture.Crypto)
	require.NoError(t, err)
	controller := &activation.Channel{ID: testfixture.ChannelID}
	p := &Peer{}
	var events []string
	require.NoError(t, p.AddProtectedConfigStage(func(*channelconfig.Bundle) (ProtectedConfigPublication, error) {
		return ProtectedConfigPublication{
			Retire:  func() error { events = append(events, "retire"); return nil },
			Publish: func() { events = append(events, "resources") },
		}, nil
	}))
	serving := &Channel{activation: controller}
	validation := &Channel{}
	validation.bundleSource = channelconfig.NewBundleSource(bundle, validation.bundleUpdate)
	lifecycle := &protectedLifecycle{
		serving: serving, validation: validation,
		callbacks: []channelconfig.BundleActor{serving.bundleUpdate, func(*channelconfig.Bundle) { events = append(events, "serving") }},
	}
	retire, publish, err := p.prepareProtectedTransport(controller, bundle)
	require.NoError(t, err)
	require.Nil(t, serving.Resources())
	require.Empty(t, events)
	require.NoError(t, retire())
	release, err := publish(bundle)
	require.NoError(t, err)
	lifecycle.publishBundle(bundle)
	require.Equal(t, []string{"retire", "resources", "serving"}, events)
	require.Same(t, bundle, serving.Resources())
	release()
}

func TestPeerGroupRegistrationDoesNotBlockSecondPublication(t *testing.T) {
	fixture := testfixture.New(t)
	genesis := testfixture.Genesis(t)
	bundle, err := channelconfig.NewBundle(testfixture.ChannelID, testfixture.Config(t, genesis), fixture.Crypto)
	require.NoError(t, err)
	controller := &activation.Channel{ID: testfixture.ChannelID}
	p := &Peer{}
	stage := func(*channelconfig.Bundle) (ProtectedConfigPublication, error) {
		return ProtectedConfigPublication{Publish: func() {}}, nil
	}
	require.NoError(t, p.withProtectedGroup(func() error {
		firstRetire, firstPublish, err := p.prepareProtectedTransport(controller, bundle)
		require.NoError(t, err)
		secondRetire, secondPublish, err := p.prepareProtectedTransport(controller, bundle)
		require.NoError(t, err)
		require.NoError(t, firstRetire())
		require.NoError(t, secondRetire())
		firstRelease, err := firstPublish(bundle)
		require.NoError(t, err)
		defer firstRelease()
		registered := make(chan error, 1)
		go func() { registered <- p.AddProtectedConfigStage(stage) }()
		select {
		case err := <-registered:
			require.ErrorContains(t, err, "unavailable during transport publication")
		case <-time.After(5 * time.Second):
			t.Fatal("stage registration blocked during a group publication")
		}
		secondRelease, err := secondPublish(bundle)
		require.NoError(t, err)
		secondRelease()
		return nil
	}))
	require.NoError(t, p.AddProtectedConfigStage(stage))
}
