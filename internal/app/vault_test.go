// This file is part of Proton Mail Bridge.
//
// Proton Mail Bridge is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Proton Mail Bridge is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Proton Mail Bridge. If not, see <https://www.gnu.org/licenses/>.

package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadBridgePasswordSeed(t *testing.T) {
	const seedFileEnv = "PROTON_BRIDGE_PASSWORD_SEED_FILE"

	t.Setenv(seedFileEnv, "")
	require.NoError(t, os.Unsetenv(seedFileEnv))
	seed, err := loadBridgePasswordSeed()
	require.NoError(t, err)
	require.Nil(t, seed)

	t.Setenv(seedFileEnv, "")
	_, err = loadBridgePasswordSeed()
	require.ErrorContains(t, err, seedFileEnv)

	seedPath := filepath.Join(t.TempDir(), "seed")
	t.Setenv(seedFileEnv, seedPath)
	_, err = loadBridgePasswordSeed()
	require.ErrorIs(t, err, os.ErrNotExist)

	for _, contents := range []string{"short", strings.Repeat("g", 64)} {
		require.NoError(t, os.WriteFile(seedPath, []byte(contents), 0o600))
		_, err = loadBridgePasswordSeed()
		require.ErrorContains(t, err, "64 hexadecimal characters")
		require.NotContains(t, err.Error(), contents)
	}

	require.NoError(t, os.WriteFile(seedPath, []byte(strings.Repeat("ab", 32)+"\n"), 0o600))
	seed, err = loadBridgePasswordSeed()
	require.NoError(t, err)
	require.NotNil(t, seed)
}
