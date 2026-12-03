/*
Copyright IBM Corp. 2017 All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package follower

import (
	"math"
	"time"

	"github.com/hyperledger/fabric-lib-go/common/flogging"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/activation"
)

const (
	// The default minimal retry interval when pulling blocks
	defaultPullRetryMinInterval = 50 * time.Millisecond
	// The default maximal retry interval when pulling blocks
	defaultPullRetryMaxInterval = 60 * time.Second

	// The default minimal height polling interval when pulling blocks after the join block
	defaultHeightPollMinInterval = 500 * time.Millisecond
	// The default maximal height polling interval when pulling blocks after the join block
	defaultHeightPollMaxInterval = 10 * time.Second
)

// Options contains some configuration options relevant to the follower.Chain.
type Options struct {
	Activation *activation.Channel
	// BaselineConfigStarting runs before a pulled config block is appended.
	// It must not wait for transport retirement. The returned handoff runs
	// only after append and verifier/endpoint updates have succeeded. If an
	// intervening step fails, the optional abort releases comparison reservations.
	// The worker retains barriers for uncertain changes until recovery.
	BaselineConfigStarting func(*cb.Block) (func() error, func(), error)
	// BaselineConfigCommitted must only enqueue work. It runs after a pulled
	// configuration was appended and installed into the follower verifier.
	BaselineConfigCommitted func(*cb.Block) error
	Logger                  *flogging.FabricLogger
	PullRetryMinInterval    time.Duration
	PullRetryMaxInterval    time.Duration
	HeightPollMinInterval   time.Duration
	HeightPollMaxInterval   time.Duration
	Cert                    []byte
	TimeAfter               TimeAfter // If nil, time.After is selected
}

func (o *Options) applyDefaults() {
	if o.Logger == nil {
		o.Logger = flogging.MustGetLogger("orderer.common.follower")
	}

	if o.PullRetryMinInterval <= 0 {
		o.PullRetryMinInterval = defaultPullRetryMinInterval
	}
	if o.PullRetryMaxInterval <= 0 {
		o.PullRetryMaxInterval = defaultPullRetryMaxInterval
	}
	if o.PullRetryMaxInterval > math.MaxInt64/2 {
		o.PullRetryMaxInterval = math.MaxInt64 / 2
	}
	if o.PullRetryMinInterval > o.PullRetryMaxInterval {
		o.PullRetryMaxInterval = o.PullRetryMinInterval
	}

	if o.HeightPollMinInterval <= 0 {
		o.HeightPollMinInterval = defaultHeightPollMinInterval
	}
	if o.HeightPollMaxInterval <= 0 {
		o.HeightPollMaxInterval = defaultHeightPollMaxInterval
	}
	if o.HeightPollMaxInterval > math.MaxInt64/2 {
		o.HeightPollMaxInterval = math.MaxInt64 / 2
	}
	if o.HeightPollMinInterval > o.HeightPollMaxInterval {
		o.HeightPollMaxInterval = o.HeightPollMinInterval
	}

	if o.TimeAfter == nil {
		o.TimeAfter = time.After
	}
}
