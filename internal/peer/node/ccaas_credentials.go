// SPDX-License-Identifier: Apache-2.0

package node

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/hyperledger/fabric/core/chaincode/extcc"
	"github.com/hyperledger/fabric/core/peer"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/enrollment"
	"github.com/hyperledger/fabric/internal/pkg/pqtransport/servicecred"
)

func managedCCAAS(registry *enrollment.Registry) (*extcc.ManagedTransports, error) {
	if registry == nil {
		return nil, nil
	}
	var snapshot *extcc.Snapshot
	if path := registry.ServiceCredentials(); path != "" {
		dir, err := servicecred.OpenActive(path)
		if err != nil {
			return nil, err
		}
		defer dir.Close()
		snapshot, err = extcc.LoadSnapshot(dir)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := snapshot.Probe(ctx, registry.TransportPolicy()); err != nil {
			return nil, err
		}
		checkpoint, err := registry.TransportPolicy().Checkpoint()
		if err != nil {
			return nil, err
		}
		logger.Infof("Authenticated managed CCAAS startup policy checkpoint=%d digest=%x profile=%s", checkpoint.Version, checkpoint.Digest, registry.TransportPolicy().Profile())
	}
	return extcc.NewManagedTransports(snapshot), nil
}

func rotateManagedCCAAS(p *peer.Peer, registry *enrollment.Registry, runtime *extcc.ManagedTransports) (bool, error) {
	path := registry.ServiceCredentials()
	if path == "" {
		return false, nil
	}
	root, err := servicecred.Open(path)
	if err != nil {
		return true, err
	}
	defer root.Close()
	name, err := root.Selection("staged")
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	dir, err := root.Snapshot(name)
	if err != nil {
		return true, err
	}
	defer dir.Close()
	staged, err := extcc.LoadSnapshot(dir)
	if err != nil {
		return true, err
	}
	err = p.PublishLocalTransport(func() error {
		logger.Infof("Fenced managed CCAAS transports for staged snapshot %s", name)
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			ready, err := root.Selection("ready")
			if err == nil && ready == name {
				break
			}
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			select {
			case <-ctx.Done():
				return errors.New("independent CCAAS credential handoff did not complete")
			case <-ticker.C:
			}
		}
		for _, marker := range []string{"active", "staged"} {
			selected, err := root.Selection(marker)
			if err != nil || selected != name {
				return fmt.Errorf("CCAAS %s selector conflicts with the staged replacement", marker)
			}
		}
		if err := staged.Probe(ctx, registry.TransportPolicy()); err != nil {
			return err
		}
		return runtime.Publish(staged)
	})
	if err == nil {
		logger.Infof("Published managed CCAAS snapshot %s", name)
	}
	return true, err
}
