/*
Copyright IBM Corp. All Rights Reserved.

SPDX-License-Identifier: Apache-2.0
*/

package cluster

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric/common/util"
	"github.com/pkg/errors"
	"go.uber.org/zap"
	"google.golang.org/grpc"
)

// RemoteContext interacts with remote cluster
// nodes. Every call can be aborted via call to Abort()
type RemoteContext struct {
	expiresAt                        time.Time
	minimumExpirationWarningInterval time.Duration
	certExpWarningThreshold          time.Duration
	Metrics                          *Metrics
	Channel                          string
	SendBuffSize                     int
	shutdownSignal                   chan struct{}
	Logger                           *flogging.FabricLogger
	endpoint                         string
	GetStreamFunc                    func(context.Context) (StepClientStream, error) // interface{}
	ProbeConn                        func(conn *grpc.ClientConn) error
	conn                             *grpc.ClientConn
	nextStreamID                     atomic.Uint64
	streamsByID                      streamsMapperReporter
	workerCount                      atomic.Uint32
	lifecycleLock                    sync.Mutex
	aborted                          bool
	pendingStreams                   map[uint64]context.CancelFunc
}

// NewStream creates a new stream.
// It is not thread safe, and Send() or Recv() block only until the timeout expires.
func (rc *RemoteContext) NewStream(timeout time.Duration) (*Stream, error) {
	if err := rc.ProbeConn(rc.conn); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.TODO())
	streamID := rc.nextStreamID.Add(1)
	rc.lifecycleLock.Lock()
	if rc.aborted {
		rc.lifecycleLock.Unlock()
		cancel()
		return nil, errAborted
	}
	if rc.pendingStreams == nil {
		rc.pendingStreams = make(map[uint64]context.CancelFunc)
	}
	rc.pendingStreams[streamID] = cancel
	rc.lifecycleLock.Unlock()
	published := false
	defer func() {
		if !published {
			cancel()
			rc.lifecycleLock.Lock()
			delete(rc.pendingStreams, streamID)
			rc.lifecycleLock.Unlock()
		}
	}()
	stream, err := rc.GetStreamFunc(ctx)
	if err != nil {
		cancel()
		return nil, errors.WithStack(err)
	}

	nodeName := commonNameFromContext(stream.Context())

	var canceled uint32

	abortChan := make(chan struct{})
	abortReason := &atomic.Value{}

	once := &sync.Once{}

	cancelWithReason := func(err error) {
		once.Do(func() {
			abortReason.Store(err.Error())
			cancel()
			rc.lifecycleLock.Lock()
			delete(rc.pendingStreams, streamID)
			rc.lifecycleLock.Unlock()
			rc.streamsByID.Delete(streamID)
			rc.Metrics.reportEgressStreamCount(rc.Channel, rc.streamsByID.size.Load())
			rc.Logger.Debugf("Stream %d to %s(%s) is aborted", streamID, nodeName, rc.endpoint)
			atomic.StoreUint32(&canceled, 1)
			close(abortChan)
		})
	}

	logger := flogging.MustGetLogger("orderer.common.cluster.step")
	stepLogger := logger.WithOptions(zap.AddCallerSkip(1))

	s := &Stream{
		Channel:      rc.Channel,
		metrics:      rc.Metrics,
		abortReason:  abortReason,
		abortChan:    abortChan,
		sendBuff:     make(chan queuedStep, rc.SendBuffSize),
		commShutdown: rc.shutdownSignal,
		NodeName:     nodeName,
		Logger:       stepLogger,
		ID:           streamID,
		Endpoint:     rc.endpoint,
		Timeout:      timeout,
		StepClient:   stream,
		Cancel:       cancelWithReason,
		canceled:     &canceled,
	}

	s.expCheck = &certificateExpirationCheck{
		minimumExpirationWarningInterval: rc.minimumExpirationWarningInterval,
		expirationWarningThreshold:       rc.certExpWarningThreshold,
		endpoint:                         s.Endpoint,
		nodeName:                         s.NodeName,
		alert: func(template string, args ...any) {
			s.Logger.Warningf(template, args...)
		},
	}

	if cert := util.ExtractCertificateFromContext(stream.Context()); cert != nil {
		s.expCheck.expiresAt = cert.NotAfter
	}

	err = stream.Auth()
	if err != nil {
		return nil, errors.Wrap(err, "failed to create new stream")
	}

	rc.Logger.Debugf("Created new stream to %s with ID of %d and buffer size of %d",
		rc.endpoint, streamID, cap(s.sendBuff))

	rc.lifecycleLock.Lock()
	if rc.aborted {
		rc.lifecycleLock.Unlock()
		return nil, errAborted
	}
	rc.streamsByID.Store(streamID, s)
	published = true
	rc.lifecycleLock.Unlock()
	rc.Metrics.reportEgressStreamCount(rc.Channel, rc.streamsByID.size.Load())

	go func() {
		count := rc.workerCount.Add(1)
		s.metrics.reportWorkerCount(rc.Channel, count)
		s.serviceStream()

		// ^0 flips all zeros to ones, which means
		// 2^32 - 1, and then we add this number wcr.workerCount.
		// It follows from commutativity of the unsigned integers group
		// that wcr.workerCount + 2^32 - 1 = wcr.workerCount - 1 + 2^32
		// which is just wcr.workerCount - 1.
		count = rc.workerCount.Add(^uint32(0))
		s.metrics.reportWorkerCount(rc.Channel, count)
	}()

	return s, nil
}

// Abort cancels current operations. The context can be used again afterwards.
func (rc *RemoteContext) Abort() {
	rc.abort(false)
}

// Retire cancels current operations and permanently rejects new streams.
func (rc *RemoteContext) Retire() {
	rc.abort(true)
}

func (rc *RemoteContext) abort(retire bool) {
	rc.lifecycleLock.Lock()
	if retire {
		rc.aborted = true
	}
	pending := make([]context.CancelFunc, 0, len(rc.pendingStreams))
	for _, cancel := range rc.pendingStreams {
		pending = append(pending, cancel)
	}
	rc.lifecycleLock.Unlock()
	for _, cancel := range pending {
		cancel()
	}
	rc.streamsByID.Range(func(_, value any) bool {
		value.(*Stream).Cancel(errAborted)
		return true
	})
}
