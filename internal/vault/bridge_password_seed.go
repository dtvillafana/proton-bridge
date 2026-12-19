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

package vault

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// BridgePasswordSeed is a 32-byte key for deriving local IMAP/SMTP passwords.
type BridgePasswordSeed struct {
	key      [32]byte
	username string
}

// LoadBridgePasswordSeed reads a hex-encoded seed, optionally scoped to a login
// address in a JSON object.
func LoadBridgePasswordSeed(path string) (*BridgePasswordSeed, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read Bridge password seed: %w", err)
	}

	seed := new(BridgePasswordSeed)
	encoded := bytes.TrimSpace(data)
	if bytes.HasPrefix(encoded, []byte("{")) {
		var config struct {
			Username string `json:"bridge_username"`
			Seed     string `json:"bridge_password_seed"`
		}
		if err := json.Unmarshal(encoded, &config); err != nil {
			return nil, errors.New("Bridge password seed configuration must be a JSON object")
		}
		seed.username = strings.TrimSpace(config.Username)
		if seed.username == "" {
			return nil, errors.New("Bridge password seed configuration requires bridge_username")
		}
		encoded = []byte(strings.TrimSpace(config.Seed))
	}

	if len(encoded) != hex.EncodedLen(len(seed.key)) {
		return nil, errors.New("Bridge password seed must contain 64 hexadecimal characters")
	}
	if _, err := hex.Decode(seed.key[:], encoded); err != nil {
		return nil, errors.New("Bridge password seed must contain 64 hexadecimal characters")
	}

	return seed, nil
}

func (seed *BridgePasswordSeed) derive(userID, primaryEmail string) []byte {
	mac := hmac.New(sha256.New, seed.key[:])
	if seed.username == "" {
		_, _ = mac.Write([]byte("proton-mail-bridge/imap-smtp-password/v1\x00"))
		_, _ = mac.Write([]byte(userID))
	} else {
		if !strings.EqualFold(seed.username, primaryEmail) {
			return nil
		}
		// The MCP has the configured address, but does not have access to the API user ID.
		_, _ = mac.Write([]byte("proton-mail-bridge/imap-smtp-password/by-login/v1\x00"))
		_, _ = mac.Write([]byte(seed.username))
	}
	// Match the stock Bridge token length and let callers apply the usual encoding.
	return mac.Sum(nil)[:16:16]
}
