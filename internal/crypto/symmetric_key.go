package crypto

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/fxamacker/cbor/v2"
)

var ErrInvalidKey = errors.New("invalid symmetric key")

type SymmetricKeyAlgorithm int

const (
	// SymmetricKeyAlgorithmAes256CbcHmac used by EncString type 2.
	SymmetricKeyAlgorithmAes256CbcHmac SymmetricKeyAlgorithm = iota + 1
	// SymmetricKeyAlgorithmXChaCha20Poly1305 used by EncString type 7 on older V2 accounts.
	SymmetricKeyAlgorithmXChaCha20Poly1305
	// SymmetricKeyAlgorithmXAes256Gcm used by EncString type 7 on V2 accounts.
	SymmetricKeyAlgorithmXAes256Gcm
)

func (receiver SymmetricKeyAlgorithm) String() string {
	switch receiver {
	case SymmetricKeyAlgorithmAes256CbcHmac:
		return "AES-256-CBC-HMAC-SHA256"
	case SymmetricKeyAlgorithmXChaCha20Poly1305:
		return "XChaCha20-Poly1305"
	case SymmetricKeyAlgorithmXAes256Gcm:
		return "XAES-256-GCM"
	default:
		return fmt.Sprintf("SymmetricKeyAlgorithm(%d)", int(receiver))
	}
}

type KeyOperation int64

const (
	KeyOperationEncrypt   KeyOperation = 3
	KeyOperationDecrypt   KeyOperation = 4
	KeyOperationWrapKey   KeyOperation = 5
	KeyOperationUnwrapKey KeyOperation = 6
)

const (
	aes256CbcHmacKeyLength = 64
	coseSymmetricKeyLength = 32
	coseKeyIDLength        = 16

	coseKeyTypeSymmetric = 4

	coseAlgorithmXChaCha20Poly1305 = -70000
	coseAlgorithmXAes256Gcm        = -70010
)

type SymmetricKey struct {
	algorithm  SymmetricKeyAlgorithm
	encKey     []byte
	macKey     []byte
	keyID      []byte
	operations []KeyOperation
	encoded    []byte
}

type coseKey struct {
	KeyType   int64          `cbor:"1,keyasint"`
	KeyID     []byte         `cbor:"2,keyasint"`
	Algorithm int64          `cbor:"3,keyasint"`
	KeyOps    []KeyOperation `cbor:"4,keyasint"`
	Key       []byte         `cbor:"-1,keyasint"`
}

var coseKeyDecMode = func() cbor.DecMode {
	mode, err := cbor.DecOptions{
		DupMapKey: cbor.DupMapKeyEnforcedAPF,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

func NewAes256CbcHmacKey(key []byte) (*SymmetricKey, error) {
	if len(key) != aes256CbcHmacKeyLength {
		return nil, fmt.Errorf("%w: expected %d-byte AES-256-CBC-HMAC key, got %d", ErrInvalidKey, aes256CbcHmacKeyLength, len(key))
	}

	encoded := bytes.Clone(key)
	return &SymmetricKey{
		algorithm: SymmetricKeyAlgorithmAes256CbcHmac,
		encKey:    encoded[:32],
		macKey:    encoded[32:],
		encoded:   encoded,
	}, nil
}

func ParseSymmetricKey(encoded []byte) (*SymmetricKey, error) {
	switch {
	case len(encoded) == aes256CbcHmacKeyLength:
		return NewAes256CbcHmacKey(encoded)
	case len(encoded) > aes256CbcHmacKeyLength:
		return parseCoseSymmetricKey(encoded)
	default:
		return nil, fmt.Errorf("%w: unsupported key length %d", ErrInvalidKey, len(encoded))
	}
}

func parseCoseSymmetricKey(encoded []byte) (*SymmetricKey, error) {
	unpadded, err := unpadKey(encoded)
	if err != nil {
		return nil, err
	}

	return parseRawCoseSymmetricKey(unpadded, encoded)
}

func parseRawCoseKey(raw []byte) (*SymmetricKey, error) {
	encoded := padBytes(raw, aes256CbcHmacKeyLength+1)
	return parseRawCoseSymmetricKey(raw, encoded)
}

func parseRawCoseSymmetricKey(unpadded []byte, encoded []byte) (*SymmetricKey, error) {
	var key coseKey
	if err := coseKeyDecMode.Unmarshal(unpadded, &key); err != nil {
		return nil, fmt.Errorf("%w: failed decoding COSE key: %w", ErrInvalidKey, err)
	}

	if key.KeyType != coseKeyTypeSymmetric {
		return nil, fmt.Errorf("%w: unsupported COSE key type %d", ErrInvalidKey, key.KeyType)
	}

	var algorithm SymmetricKeyAlgorithm
	switch key.Algorithm {
	case coseAlgorithmXChaCha20Poly1305:
		algorithm = SymmetricKeyAlgorithmXChaCha20Poly1305
	case coseAlgorithmXAes256Gcm:
		algorithm = SymmetricKeyAlgorithmXAes256Gcm
	default:
		return nil, fmt.Errorf("%w: unsupported COSE key algorithm %d", ErrInvalidKey, key.Algorithm)
	}

	if len(key.Key) != coseSymmetricKeyLength {
		return nil, fmt.Errorf("%w: expected %d-byte %s key, got %d", ErrInvalidKey, coseSymmetricKeyLength, algorithm, len(key.Key))
	}
	if len(key.KeyID) != coseKeyIDLength {
		return nil, fmt.Errorf("%w: expected %d-byte key ID, got %d", ErrInvalidKey, coseKeyIDLength, len(key.KeyID))
	}
	for _, operation := range key.KeyOps {
		switch operation {
		case KeyOperationEncrypt, KeyOperationDecrypt, KeyOperationWrapKey, KeyOperationUnwrapKey:
		default:
			return nil, fmt.Errorf("%w: unsupported key operation %d", ErrInvalidKey, operation)
		}
	}

	return &SymmetricKey{
		algorithm:  algorithm,
		encKey:     key.Key,
		keyID:      key.KeyID,
		operations: key.KeyOps,
		encoded:    bytes.Clone(encoded),
	}, nil
}

func unpadKey(padded []byte) ([]byte, error) {
	unpadded, err := unpadBytes(padded)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid key padding", ErrInvalidKey)
	}

	return unpadded, nil
}

func padBytes(data []byte, minLength int) []byte {
	padLength := max(minLength-len(data), 1)
	padded := make([]byte, len(data), len(data)+padLength)
	copy(padded, data)
	return append(padded, bytes.Repeat([]byte{byte(padLength)}, padLength)...)
}

func unpadBytes(padded []byte) ([]byte, error) {
	if len(padded) == 0 {
		return nil, errors.New("invalid padding")
	}
	padLength := int(padded[len(padded)-1])
	if padLength == 0 || padLength > len(padded) {
		return nil, errors.New("invalid padding")
	}

	return padded[:len(padded)-padLength], nil
}

func (receiver *SymmetricKey) Algorithm() SymmetricKeyAlgorithm {
	return receiver.algorithm
}

func (receiver *SymmetricKey) KeyID() []byte {
	return bytes.Clone(receiver.keyID)
}

func (receiver *SymmetricKey) SupportsOperation(operation KeyOperation) bool {
	if receiver.algorithm == SymmetricKeyAlgorithmAes256CbcHmac {
		return true
	}

	return slices.Contains(receiver.operations, operation)
}

func (receiver *SymmetricKey) Encoded() []byte {
	return bytes.Clone(receiver.encoded)
}

func (receiver *SymmetricKey) Equal(other *SymmetricKey) bool {
	if receiver == nil || other == nil {
		return receiver == other
	}

	return bytes.Equal(receiver.encoded, other.encoded)
}

func (receiver *SymmetricKey) aes256CbcHmacKeys() (encKey, macKey []byte, err error) {
	if receiver == nil {
		return nil, nil, fmt.Errorf("%w: key is nil", ErrInvalidKey)
	}
	if receiver.algorithm != SymmetricKeyAlgorithmAes256CbcHmac {
		return nil, nil, fmt.Errorf("%w: expected %s key, got %s", ErrInvalidKey, SymmetricKeyAlgorithmAes256CbcHmac, receiver.algorithm)
	}

	return receiver.encKey, receiver.macKey, nil
}

func (receiver *SymmetricKey) MarshalJSON() ([]byte, error) {
	return json.Marshal(receiver.encoded)
}

func (receiver *SymmetricKey) UnmarshalJSON(data []byte) error {
	var encoded []byte
	if err := json.Unmarshal(data, &encoded); err != nil {
		return err
	}

	key, err := ParseSymmetricKey(encoded)
	if err != nil {
		return err
	}

	*receiver = *key
	return nil
}

func (receiver *SymmetricKey) String() string {
	if receiver == nil {
		return "SymmetricKey(nil)"
	}

	return fmt.Sprintf("SymmetricKey(%s)", receiver.algorithm)
}

func (receiver *SymmetricKey) GoString() string {
	return receiver.String()
}
