package crypto

import (
	"bytes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"filippo.io/xaes256gcm"
	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/chacha20poly1305"
)

var ErrUnsupportedEncryption = errors.New("unsupported encryption")

const (
	coseEncrypt0Tag = 16

	coseHeaderAlgorithm   = 1
	coseHeaderContentType = 3
	coseHeaderKeyID       = 4
	coseHeaderIV          = 5
)

type contentFormat int

const (
	contentFormatOther contentFormat = iota
	contentFormatUtf8
	contentFormatLegacyKey
	contentFormatCoseKey
	contentFormatPkcs8
	contentFormatOctetStream
)

const (
	contentTypePaddedUtf8 = "application/x.bitwarden.utf8-padded"
	contentTypeLegacyKey  = "application/x.bitwarden.legacy-key"

	// see https://www.iana.org/assignments/core-parameters
	coapContentFormatOctetStream = 42
	coapContentFormatCoseKey     = 101
	coapContentFormatPkcs8       = 284
)

type coseEncrypt0 struct {
	_           struct{} `cbor:",toarray"`
	Protected   []byte
	Unprotected coseUnprotectedHeader
	Ciphertext  []byte
}

type coseProtectedHeader struct {
	Algorithm   *int64          `cbor:"1,keyasint,omitempty"`
	ContentType cbor.RawMessage `cbor:"3,keyasint,omitempty"`
	KeyID       []byte          `cbor:"4,keyasint,omitempty"`
}

type coseUnprotectedHeader struct {
	IV []byte `cbor:"5,keyasint,omitempty"`
}

func decryptCoseEncString(payload string, key *SymmetricKey) ([]byte, contentFormat, error) {
	if key == nil {
		return nil, contentFormatOther, fmt.Errorf("%w: key is nil", ErrInvalidKey)
	}
	if strings.Contains(payload, "|") {
		return nil, contentFormatOther, fmt.Errorf("%w: unexpected payload parts", ErrInvalidEncryptedString)
	}

	data, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return nil, contentFormatOther, fmt.Errorf("%w: failed base64 decoding COSE message: %w", ErrInvalidEncryptedString, err)
	}

	message, err := decodeCoseEncrypt0(data)
	if err != nil {
		return nil, contentFormatOther, err
	}

	var header coseProtectedHeader
	if err = coseKeyDecMode.Unmarshal(message.Protected, &header); err != nil {
		return nil, contentFormatOther, fmt.Errorf("%w: failed decoding COSE protected header: %w", ErrInvalidEncryptedString, err)
	}
	if header.Algorithm == nil {
		return nil, contentFormatOther, fmt.Errorf("%w: COSE message has no algorithm", ErrInvalidEncryptedString)
	}
	format, err := parseContentFormat(header.ContentType)
	if err != nil {
		return nil, contentFormatOther, err
	}

	aead, err := coseAead(*header.Algorithm, key)
	if err != nil {
		return nil, contentFormatOther, err
	}
	if !bytes.Equal(header.KeyID, key.keyID) {
		return nil, contentFormatOther, fmt.Errorf("%w: COSE message was encrypted with a different key", ErrInvalidKey)
	}
	if len(message.Unprotected.IV) != aead.NonceSize() {
		return nil, contentFormatOther, fmt.Errorf("%w: invalid nonce length %d", ErrInvalidEncryptedString, len(message.Unprotected.IV))
	}

	aad, err := coseEncrypt0AAD(message.Protected)
	if err != nil {
		return nil, contentFormatOther, err
	}

	plaintext, err := aead.Open(nil, message.Unprotected.IV, message.Ciphertext, aad)
	if err != nil {
		return nil, contentFormatOther, fmt.Errorf("failed decrypting COSE message: %w", err)
	}

	if format == contentFormatUtf8 {
		plaintext, err = unpadBytes(plaintext)
		if err != nil {
			return nil, contentFormatOther, fmt.Errorf("%w: invalid plaintext padding", ErrInvalidEncryptedString)
		}
	}

	return plaintext, format, nil
}

func decodeCoseEncrypt0(data []byte) (*coseEncrypt0, error) {
	if len(data) > 0 && data[0] == 0xd0 {
		var tag cbor.RawTag
		if err := coseKeyDecMode.Unmarshal(data, &tag); err != nil {
			return nil, fmt.Errorf("%w: failed decoding COSE tag: %w", ErrInvalidEncryptedString, err)
		}
		if tag.Number != coseEncrypt0Tag {
			return nil, fmt.Errorf("%w: unexpected COSE tag %d", ErrInvalidEncryptedString, tag.Number)
		}
		data = tag.Content
	}

	var message coseEncrypt0
	if err := coseKeyDecMode.Unmarshal(data, &message); err != nil {
		return nil, fmt.Errorf("%w: failed decoding COSE_Encrypt0: %w", ErrInvalidEncryptedString, err)
	}

	return &message, nil
}

func parseContentFormat(raw cbor.RawMessage) (contentFormat, error) {
	if len(raw) == 0 {
		return contentFormatOther, fmt.Errorf("%w: COSE message has no content type", ErrInvalidEncryptedString)
	}

	var text string
	if err := coseKeyDecMode.Unmarshal(raw, &text); err == nil {
		switch text {
		case contentTypePaddedUtf8:
			return contentFormatUtf8, nil
		case contentTypeLegacyKey:
			return contentFormatLegacyKey, nil
		default:
			return contentFormatOther, nil
		}
	}

	var number uint64
	if err := coseKeyDecMode.Unmarshal(raw, &number); err != nil {
		return contentFormatOther, fmt.Errorf("%w: invalid COSE content type", ErrInvalidEncryptedString)
	}
	switch number {
	case coapContentFormatOctetStream:
		return contentFormatOctetStream, nil
	case coapContentFormatCoseKey:
		return contentFormatCoseKey, nil
	case coapContentFormatPkcs8:
		return contentFormatPkcs8, nil
	default:
		return contentFormatOther, nil
	}
}

func coseAead(algorithm int64, key *SymmetricKey) (cipher.AEAD, error) {
	switch {
	case algorithm == coseAlgorithmXChaCha20Poly1305 && key.algorithm == SymmetricKeyAlgorithmXChaCha20Poly1305:
		return chacha20poly1305.NewX(key.encKey)
	case algorithm == coseAlgorithmXAes256Gcm && key.algorithm == SymmetricKeyAlgorithmXAes256Gcm:
		return xaes256gcm.NewWithManualNonces(key.encKey)
	case algorithm == coseAlgorithmXChaCha20Poly1305, algorithm == coseAlgorithmXAes256Gcm:
		return nil, fmt.Errorf("%w: COSE algorithm %d cannot be used with a %s key", ErrInvalidKey, algorithm, key.algorithm)
	default:
		return nil, fmt.Errorf("%w: COSE algorithm %d", ErrUnsupportedEncryption, algorithm)
	}
}

func coseEncrypt0AAD(protected []byte) ([]byte, error) {
	aad, err := cbor.Marshal([]any{"Encrypt0", protected, []byte{}})
	if err != nil {
		return nil, fmt.Errorf("failed encoding COSE Enc_structure: %w", err)
	}

	return aad, nil
}
