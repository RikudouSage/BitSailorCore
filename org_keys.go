package bitwarden

import (
	"fmt"

	"github.com/google/uuid"
	"go.chrastecky.dev/bitsailor-core/bitwarden/internal/crypto"
	"go.chrastecky.dev/bitsailor-core/bitwarden/result"
)

func (receiver *vault) getOrganizationKeys(session *result.Session) (map[uuid.UUID]*crypto.SymmetricKey, error) {
	if session.Encryption.OrganizationKeys != nil {
		return session.Encryption.OrganizationKeys, nil
	}

	privateKeyBytes, err := crypto.DecryptBytes(*session.Encryption.EncryptedPrivateKey, session.Encryption.UserKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt private key: %w", err)
	}

	privateKey, err := crypto.ParseRSAPrivateKey(privateKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	decryptedOrgKeys := make(map[uuid.UUID]*crypto.SymmetricKey)
	for orgId, orgKey := range receiver.vaultData.GetOrganizationKeys() {
		orgKeyBytes, err := crypto.DecryptRSAEncString(orgKey, privateKey)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt organization key: %w", err)
		}
		decryptedOrgKeys[orgId], err = crypto.ParseSymmetricKey(orgKeyBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse organization key: %w", err)
		}
	}

	return decryptedOrgKeys, nil
}
