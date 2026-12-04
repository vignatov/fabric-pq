// SPDX-License-Identifier: Apache-2.0

package servicecred

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPQ40B3PrivateSnapshot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "credential")
	require.NoError(t, os.Mkdir(root, 0o700))
	name := "snapshot-one"
	slot := filepath.Join(root, name)
	require.NoError(t, os.Mkdir(slot, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "active"), []byte(name+"\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(slot, "key.pem"), []byte("fixture"), 0o644))
	require.NoError(t, os.Symlink("key.pem", filepath.Join(slot, "link.pem")))
	active, err := OpenActive(root)
	require.NoError(t, err)
	defer active.Close()
	_, err = active.Read("key.pem")
	require.ErrorContains(t, err, "permissions")
	_, err = active.Read("link.pem")
	require.Error(t, err)
	require.NoError(t, os.Chmod(filepath.Join(slot, "key.pem"), 0o600))
	key, err := active.Read("key.pem")
	require.NoError(t, err)
	require.Equal(t, "fixture", string(key))
	require.NoError(t, os.WriteFile(filepath.Join(root, "staged"), []byte("snapshot-two\n"), 0o600))
	_, err = OpenActive(root)
	require.ErrorContains(t, err, "requires supervised recovery")
}
