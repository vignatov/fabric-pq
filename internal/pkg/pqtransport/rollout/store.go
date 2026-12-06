// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const journalName = "rollout-state.json"

var ErrNoState = errors.New("no rollout state")

type (
	atomicWriter  func(dir, temp, final string, data []byte, perm os.FileMode) error
	directorySync func(string) error
)

type Store struct {
	dir     string
	path    string
	write   atomicWriter
	syncDir directorySync
}

func NewStore(dir string) (*Store, error) {
	if err := cleanAbsolute("rollout state directory", dir); err != nil {
		return nil, err
	}
	store := &Store{dir: dir, path: filepath.Join(dir, journalName), write: writeAtomic, syncDir: syncDirectory}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create rollout state directory: %w", err)
	}
	return store, nil
}

func (s *Store) Load(config *Config) (*State, error) {
	info, err := os.Lstat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoState
	}
	if err != nil {
		return nil, fmt.Errorf("stat rollout state: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("rollout state must be a regular non-symlink file")
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return nil, fmt.Errorf("read rollout state: %w", err)
	}
	var state State
	if err := decodeStrict(data, &state); err != nil {
		return nil, fmt.Errorf("decode rollout state: %w", err)
	}
	canonical, err := json.Marshal(&state)
	if err != nil || string(canonical) != string(data) {
		return nil, errors.New("rollout state is not canonical")
	}
	if err := state.Validate(config); err != nil {
		return nil, err
	}
	return &state, nil
}

func (s *Store) Save(state *State, config *Config) error {
	if err := state.Validate(config); err != nil {
		return err
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	temp := fmt.Sprintf(".%s.%s.tmp", journalName, hex.EncodeToString(nonce[:]))
	if err := s.write(s.dir, temp, journalName, data, 0o600); err != nil {
		return fmt.Errorf("persist rollout state: %w", err)
	}
	if err := s.syncDir(s.dir); err != nil {
		return fmt.Errorf("sync rollout state directory: %w", err)
	}
	return nil
}

func (s *Store) Path() string {
	return s.path
}

func writeAtomic(dir, temp, final string, data []byte, perm os.FileMode) error {
	tempPath := filepath.Join(dir, temp)
	finalPath := filepath.Join(dir, final)
	file, err := os.OpenFile(tempPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
		_ = os.Remove(tempPath)
	}()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	closed = true
	return os.Rename(tempPath, finalPath)
}
