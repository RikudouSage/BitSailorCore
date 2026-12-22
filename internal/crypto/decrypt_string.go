package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

var ErrInvalidEncryptedString = errors.New("invalid encrypted string")

func DecryptNullableString(encrypted *string, key *SymmetricKey) (*string, error) {
	if encrypted == nil {
		return nil, nil
	}

	result, err := DecryptString(*encrypted, key)
	if err != nil {
		return nil, err
	}

	return new(result), nil
}

func DecryptString(encrypted string, key *SymmetricKey) (string, error) {
	decrypted, err := DecryptBytes(encrypted, key)
	if err != nil {
		return "", err
	}

	return string(decrypted), nil
}

func DecryptBytes(encrypted string, key *SymmetricKey) ([]byte, error) {
	encType, payload, ok := strings.Cut(encrypted, ".")
	if !ok {
		return nil, ErrInvalidEncryptedString
	}

	switch encType {
	case "2":
		return decryptAes256CbcHmac(payload, key)
	case "7":
		plaintext, _, err := decryptCoseEncString(payload, key)
		return plaintext, err
	default:
		return nil, fmt.Errorf("%w: unsupported encrypted string type: %s", ErrInvalidEncryptedString, encType)
	}
}

func decryptAes256CbcHmac(encrypted string, key *SymmetricKey) ([]byte, error) {
	encKey, macKey, err := key.aes256CbcHmacKeys()
	if err != nil {
		return nil, err
	}

	payload := strings.Split(encrypted, "|")
	if len(payload) != 3 {
		return nil, fmt.Errorf("%w payload", ErrInvalidEncryptedString)
	}

	iv, err := base64.StdEncoding.DecodeString(payload[0])
	if err != nil {
		return nil, fmt.Errorf("%w: failed base64 decoding iv: %w", ErrInvalidEncryptedString, err)
	}

	ciphertext, err := base64.StdEncoding.DecodeString(payload[1])
	if err != nil {
		return nil, fmt.Errorf("%w: failed base64 decoding ciphertext: %w", ErrInvalidEncryptedString, err)
	}

	expectedMAC, err := base64.StdEncoding.DecodeString(payload[2])
	if err != nil {
		return nil, fmt.Errorf("%w: failed base64 decoding mac: %w", ErrInvalidEncryptedString, err)
	}

	mac := hmac.New(sha256.New, macKey)
	mac.Write(iv)
	mac.Write(ciphertext)

	if !hmac.Equal(mac.Sum(nil), expectedMAC) {
		return nil, fmt.Errorf("invalid mac")
	}

	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}

	plaintext := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plaintext, ciphertext)

	result, err := pkcs7Unpad(plaintext, aes.BlockSize)
	if err != nil {
		return nil, fmt.Errorf("failed unpadding plaintext: %w", err)
	}

	return result, nil
}
