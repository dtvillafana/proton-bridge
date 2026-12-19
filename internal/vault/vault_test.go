// Copyright (c) 2026 Proton AG
//
// This file is part of Proton Mail Bridge.
//
// Proton Mail Bridge is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Proton Mail Bridge is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Proton Mail Bridge.  If not, see <https://www.gnu.org/licenses/>.

package vault_test

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/ProtonMail/gluon/async"
	"github.com/ProtonMail/proton-bridge/v3/internal/vault"
	"github.com/ProtonMail/proton-bridge/v3/pkg/ports"
	"github.com/stretchr/testify/require"
)

func TestVault_Corrupt(t *testing.T) {
	vaultDir, gluonDir := t.TempDir(), t.TempDir()

	{
		_, corrupt, err := vault.New(vaultDir, gluonDir, []byte("my secret key"), async.NoopPanicHandler{})
		require.NoError(t, err)
		require.NoError(t, corrupt)
	}

	{
		_, corrupt, err := vault.New(vaultDir, gluonDir, []byte("my secret key"), async.NoopPanicHandler{})
		require.NoError(t, err)
		require.NoError(t, corrupt)
	}

	{
		_, corrupt, err := vault.New(vaultDir, gluonDir, []byte("bad key"), async.NoopPanicHandler{})
		require.NoError(t, err)
		require.ErrorIs(t, corrupt, vault.ErrDecryptFailed)
	}
}

func TestVault_Corrupt_JunkData(t *testing.T) {
	vaultDir, gluonDir := t.TempDir(), t.TempDir()

	{
		_, corrupt, err := vault.New(vaultDir, gluonDir, []byte("my secret key"), async.NoopPanicHandler{})
		require.NoError(t, err)
		require.NoError(t, corrupt)
	}

	{
		_, corrupt, err := vault.New(vaultDir, gluonDir, []byte("my secret key"), async.NoopPanicHandler{})
		require.NoError(t, err)
		require.NoError(t, corrupt)
	}

	{
		f, err := os.OpenFile(filepath.Join(vaultDir, "vault.enc"), os.O_WRONLY, 0o600)
		require.NoError(t, err)
		defer f.Close() //nolint:errcheck

		_, err = f.Write([]byte("junk data"))
		require.NoError(t, err)

		_, corrupt, err := vault.New(vaultDir, gluonDir, []byte("my secret key"), async.NoopPanicHandler{})
		require.NoError(t, err)
		require.ErrorIs(t, corrupt, vault.ErrUnmarshal)
	}
}

func TestVault_Reset(t *testing.T) {
	s := newVault(t)

	// Write some data.
	require.NoError(t, s.SetIMAPPort(1234))
	require.NoError(t, s.SetSMTPPort(5678))

	// The data was written.
	require.Equal(t, 1234, s.GetIMAPPort())
	require.Equal(t, 5678, s.GetSMTPPort())

	// Reset.
	require.NoError(t, s.Reset(s.GetGluonCacheDir()))

	// The data is gone.
	require.Equal(t, ports.FindFreePortFrom(1143), s.GetIMAPPort())
	require.Equal(t, ports.FindFreePortFrom(1025), s.GetSMTPPort())
}

func TestVault_BridgePasswordSeed(t *testing.T) {
	const (
		accountID = "account-id"
		seedHex   = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	)
	vaultDir, gluonDir := t.TempDir(), t.TempDir()
	key := []byte("my secret key")
	seedPath := filepath.Join(t.TempDir(), "seed")
	writeAndLoadSeed := func(contents string) *vault.BridgePasswordSeed {
		t.Helper()
		require.NoError(t, os.WriteFile(seedPath, []byte(contents+"\n"), 0o600))
		seed, err := vault.LoadBridgePasswordSeed(seedPath)
		require.NoError(t, err)
		return seed
	}
	openVault := func(dir string, seed *vault.BridgePasswordSeed) *vault.Vault {
		t.Helper()
		v, corrupt, err := vault.NewWithBridgePasswordSeed(dir, gluonDir, key, async.NoopPanicHandler{}, seed)
		require.NoError(t, err)
		require.NoError(t, corrupt)
		return v
	}
	addUser := func(v *vault.Vault, id string) *vault.User {
		t.Helper()
		user, err := v.AddUser(id, id, id+"@pm.me", "authUID", "authRef", []byte("keyPass"))
		require.NoError(t, err)
		return user
	}

	original := openVault(vaultDir, nil)
	user := addUser(original, accountID)
	originalPassword := user.BridgePass()
	require.NoError(t, user.Close())
	require.NoError(t, original.Close())

	seed := writeAndLoadSeed(seedHex)
	seeded := openVault(vaultDir, seed)
	var derivedPassword []byte
	require.NoError(t, seeded.GetUser(accountID, func(user *vault.User) {
		derivedPassword = user.BridgePass()
		require.Equal(t, "47b26493ca66492690b726a5e1d40989", hex.EncodeToString(derivedPassword))
		require.Equal(t, "authRef", user.AuthRef())
	}))
	require.NoError(t, seeded.Close())

	other := openVault(t.TempDir(), seed)
	require.Equal(t, derivedPassword, addUser(other, accountID).BridgePass())
	require.NotEqual(t, derivedPassword, addUser(other, "another-account").BridgePass())

	rotated := openVault(vaultDir, writeAndLoadSeed("ff"+seedHex[2:]))
	require.NoError(t, rotated.GetUser(accountID, func(user *vault.User) {
		require.NotEqual(t, derivedPassword, user.BridgePass())
	}))
	require.NoError(t, rotated.Close())

	scoped := openVault(vaultDir, writeAndLoadSeed(
		`{"bridge_username":"account-id@pm.me","bridge_password_seed":"`+seedHex+`"}`,
	))
	require.NoError(t, scoped.GetUser(accountID, func(user *vault.User) {
		require.Equal(t, "bfb4f09c325e1643fd1c1b893d77aae4", hex.EncodeToString(user.BridgePass()))
		// The configured account is matched case-insensitively.
		require.NoError(t, user.SetPrimaryEmail("ACCOUNT-ID@PM.ME"))
		require.Equal(t, "bfb4f09c325e1643fd1c1b893d77aae4", hex.EncodeToString(user.BridgePass()))
	}))
	otherUser := addUser(scoped, "unconfigured-account")
	require.NoError(t, otherUser.SetBridgePass([]byte("other password")))
	require.Equal(t, []byte("other password"), otherUser.BridgePass())
	require.NoError(t, otherUser.Close())
	require.NoError(t, scoped.Close())

	unseeded := openVault(vaultDir, nil)
	require.NoError(t, unseeded.GetUser(accountID, func(user *vault.User) {
		require.Equal(t, originalPassword, user.BridgePass())
	}))
}

func newVault(t *testing.T) *vault.Vault {
	t.Helper()

	s, corrupt, err := vault.New(t.TempDir(), t.TempDir(), []byte("my secret key"), async.NoopPanicHandler{})
	require.NoError(t, err)
	require.NoError(t, corrupt)

	return s
}
