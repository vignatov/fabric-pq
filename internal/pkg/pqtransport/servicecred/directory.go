// SPDX-License-Identifier: Apache-2.0

// Package servicecred loads operator-provisioned TLS material from a private
// local directory. The signed enrollment selects the directory for Fabric nodes.
package servicecred

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const maxFileSize = 1 << 20

var component = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")

// Directory holds a private directory open while loading one credential set.
type Directory struct {
	file *os.File
}

func Open(path string) (*Directory, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("service credential directory must be an absolute clean path")
	}
	f, err := openDirectory(path)
	if err != nil {
		return nil, fmt.Errorf("open private service credentials: %w", err)
	}
	return &Directory{file: f}, nil
}

func (d *Directory) Close() error {
	return d.file.Close()
}

func (d *Directory) child(name string) (*Directory, error) {
	if !component.MatchString(name) {
		return nil, errors.New("invalid credential snapshot name")
	}
	f, err := openPrivateAt(d.file, name, true)
	if err != nil {
		return nil, fmt.Errorf("open service credential snapshot: %w", err)
	}
	return &Directory{file: f}, nil
}

func (d *Directory) Read(name string) ([]byte, error) {
	if !component.MatchString(name) {
		return nil, errors.New("invalid credential file name")
	}
	f, err := openPrivateAt(d.file, name, false)
	if err != nil {
		return nil, fmt.Errorf("open service credential file: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("read service credential file: %w", err)
	}
	if len(b) > maxFileSize {
		return nil, errors.New("service credential file is too large")
	}
	return b, nil
}

func (d *Directory) Decode(name string, dest any) error {
	b, err := d.Read(name)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, dest, json.RejectUnknownMembers(true)); err != nil {
		return errors.New("invalid service credential descriptor")
	}
	return nil
}

// Selection reads a named snapshot selector such as active or staged.
func (d *Directory) Selection(selector string) (string, error) {
	b, err := d.Read(selector)
	if err != nil {
		return "", err
	}
	name := string(bytes.TrimSuffix(b, []byte("\n")))
	if !strings.HasPrefix(name, "snapshot-") || !component.MatchString(name) {
		return "", errors.New("invalid service credential snapshot selector")
	}
	return name, nil
}

// Snapshot opens a version of the provisioned files without following links.
func (d *Directory) Snapshot(name string) (*Directory, error) {
	if !strings.HasPrefix(name, "snapshot-") {
		return nil, errors.New("invalid service credential snapshot name")
	}
	return d.child(name)
}

// OpenActive refuses startup during an uncompleted credential handoff.
func OpenActive(path string) (*Directory, error) {
	root, err := Open(path)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if _, err := root.Read("staged"); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("service credential handoff requires supervised recovery")
	}
	name, err := root.Selection("active")
	if err != nil {
		return nil, err
	}
	return root.Snapshot(name)
}
