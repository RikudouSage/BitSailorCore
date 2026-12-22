package crypto

import (
	"fmt"
	"strings"
)

func DecryptSymmetricKey(encrypted string, wrappingKey *SymmetricKey) (*SymmetricKey, error) {
	encType, payload, ok := strings.Cut(encrypted, ".")
	if !ok {
		return nil, ErrInvalidEncryptedString
	}
	if encType != "7" {
		decrypted, err := DecryptBytes(encrypted, wrappingKey)
		if err != nil {
			return nil, err
		}
		return ParseSymmetricKey(decrypted)
	}

	decrypted, format, err := decryptCoseEncString(payload, wrappingKey)
	if err != nil {
		return nil, err
	}
	switch format {
	case contentFormatLegacyKey:
		return ParseSymmetricKey(decrypted)
	case contentFormatCoseKey:
		return parseRawCoseKey(decrypted)
	default:
		return nil, fmt.Errorf("%w: encrypted value does not contain a symmetric key", ErrInvalidKey)
	}
}
