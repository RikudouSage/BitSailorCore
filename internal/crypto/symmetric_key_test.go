package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Test vectors from the official Bitwarden SDK (bitwarden/sdk-internal, crates/bitwarden-crypto).
const (
	testXChaCha20Poly1305Key = "pQEEAlDib+JxbqMBlcd3KTUesbufAzoAARFvBIQDBAUGIFggt79surJXmqhPhYuuqi9ZyPfieebmtw2OsmN5SDrb4yUB"
	testXAes256GcmKey        = "pQEEAlD+ZvKs0+kPMMTp4ClHkzQwAzoAARF5BIQDBAUGIFgg4FkbxCaU91bbTVw3e1cUO6S2oTqSISiySl5LrSfwOt8B"
	testAes256GcmKey         = "pQEEAlACAgICAgICAgICAgICAgICAwMEhAMEBQYgWCABAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
	testLegacyKey            = "zJn720+PbyN69qSpCQsC2kU26ZculfxQsEbpsl7DV3PC1/4yCT6UF+iZJ9r9iguxQOxvXZuLSdcnwgcAke4oxA=="
)

func mustAes256CbcHmacKey(t *testing.T, raw string) *SymmetricKey {
	t.Helper()

	key, err := NewAes256CbcHmacKey([]byte(raw))
	if err != nil {
		t.Fatalf("NewAes256CbcHmacKey() returned error: %v", err)
	}
	return key
}

func mustDecodeBase64(t *testing.T, value string) []byte {
	t.Helper()

	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		t.Fatalf("failed decoding base64: %v", err)
	}
	return decoded
}

func TestParseSymmetricKey(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		encoded   string
		algorithm SymmetricKeyAlgorithm
		keyID     bool
	}{
		{name: "legacy", encoded: testLegacyKey, algorithm: SymmetricKeyAlgorithmAes256CbcHmac},
		{name: "xchacha20-poly1305", encoded: testXChaCha20Poly1305Key, algorithm: SymmetricKeyAlgorithmXChaCha20Poly1305, keyID: true},
		{name: "xaes-256-gcm", encoded: testXAes256GcmKey, algorithm: SymmetricKeyAlgorithmXAes256Gcm, keyID: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			encoded := mustDecodeBase64(t, test.encoded)
			key, err := ParseSymmetricKey(encoded)
			if err != nil {
				t.Fatalf("ParseSymmetricKey() returned error: %v", err)
			}
			if key.Algorithm() != test.algorithm {
				t.Fatalf("Algorithm() = %s, want %s", key.Algorithm(), test.algorithm)
			}
			if !bytes.Equal(key.Encoded(), encoded) {
				t.Fatal("Encoded() does not round-trip the input encoding")
			}
			if test.keyID && len(key.KeyID()) != coseKeyIDLength {
				t.Fatalf("KeyID() length = %d, want %d", len(key.KeyID()), coseKeyIDLength)
			}
			if !test.keyID && key.KeyID() != nil {
				t.Fatal("KeyID() should be nil for a legacy key")
			}
			for _, operation := range []KeyOperation{KeyOperationEncrypt, KeyOperationDecrypt, KeyOperationWrapKey, KeyOperationUnwrapKey} {
				if !key.SupportsOperation(operation) {
					t.Fatalf("SupportsOperation(%d) = false, want true", operation)
				}
			}
		})
	}
}

func TestParseSymmetricKeyRejectsInvalidKeys(t *testing.T) {
	t.Parallel()

	xchacha := mustDecodeBase64(t, testXChaCha20Poly1305Key)
	unsupportedOperation := bytes.Clone(xchacha)
	// The key_ops array is [3, 4, 5, 6]; replace "encrypt" (3) with "sign" (1).
	unsupportedOperation[bytes.Index(unsupportedOperation, []byte{0x84, 0x03, 0x04})+1] = 0x01

	tests := []struct {
		name    string
		encoded []byte
	}{
		{name: "empty", encoded: nil},
		{name: "unsupported legacy aes-cbc length", encoded: make([]byte, 32)},
		{name: "unsupported aes-256-gcm algorithm", encoded: mustDecodeBase64(t, testAes256GcmKey)},
		{name: "zero padding", encoded: append(bytes.Clone(xchacha[:len(xchacha)-1]), 0x00)},
		{name: "padding longer than key", encoded: append(bytes.Clone(xchacha[:len(xchacha)-1]), 0xff)},
		{name: "truncated cbor", encoded: append(bytes.Clone(xchacha[:len(xchacha)-10]), 0x01)},
		{name: "unsupported key operation", encoded: unsupportedOperation},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if _, err := ParseSymmetricKey(test.encoded); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("ParseSymmetricKey() error = %v, want ErrInvalidKey", err)
			}
		})
	}
}

func TestSymmetricKeyJSONLoadsLegacySessionFormat(t *testing.T) {
	t.Parallel()

	// Before keys were typed, sessions stored the raw 64-byte key, which encoding/json writes as base64.
	raw := mustDecodeBase64(t, testLegacyKey)
	legacyJSON, err := json.Marshal(struct {
		UserKey []byte `json:"userKey"`
	}{UserKey: raw})
	if err != nil {
		t.Fatalf("json.Marshal() returned error: %v", err)
	}

	var loaded struct {
		UserKey *SymmetricKey `json:"userKey"`
	}
	if err = json.Unmarshal(legacyJSON, &loaded); err != nil {
		t.Fatalf("json.Unmarshal() returned error: %v", err)
	}
	if loaded.UserKey.Algorithm() != SymmetricKeyAlgorithmAes256CbcHmac || !bytes.Equal(loaded.UserKey.Encoded(), raw) {
		t.Fatal("legacy session key did not load as the same AES-256-CBC-HMAC key")
	}

	reencoded, err := json.Marshal(loaded)
	if err != nil {
		t.Fatalf("json.Marshal() returned error: %v", err)
	}
	if !bytes.Equal(reencoded, legacyJSON) {
		t.Fatalf("legacy key re-encoded as %s, want %s", reencoded, legacyJSON)
	}
}

func TestSymmetricKeyJSONRoundTrip(t *testing.T) {
	t.Parallel()

	for _, encoded := range []string{testLegacyKey, testXChaCha20Poly1305Key, testXAes256GcmKey} {
		key, err := ParseSymmetricKey(mustDecodeBase64(t, encoded))
		if err != nil {
			t.Fatalf("ParseSymmetricKey() returned error: %v", err)
		}

		data, err := json.Marshal(map[string]*SymmetricKey{"key": key, "missing": nil})
		if err != nil {
			t.Fatalf("json.Marshal() returned error: %v", err)
		}

		var loaded map[string]*SymmetricKey
		if err = json.Unmarshal(data, &loaded); err != nil {
			t.Fatalf("json.Unmarshal() returned error: %v", err)
		}
		if !loaded["key"].Equal(key) {
			t.Fatalf("%s key did not round-trip through JSON", key.Algorithm())
		}
		if loaded["missing"] != nil {
			t.Fatal("nil key did not round-trip through JSON as nil")
		}
	}
}

func TestSymmetricKeyFormattingHidesKeyMaterial(t *testing.T) {
	t.Parallel()

	key := mustAes256CbcHmacKey(t, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		formatted := fmt.Sprintf(verb, key)
		if strings.Contains(formatted, "0123") || strings.Contains(formatted, "[48 49") {
			t.Fatalf("formatting with %s leaked key material: %s", verb, formatted)
		}
	}
}

func TestDecryptUserKeyParsesV2UserKey(t *testing.T) {
	t.Parallel()

	masterKey := bytes.Repeat([]byte{0x42}, 32)
	encKey, macKey, err := stretchMasterKey(masterKey)
	if err != nil {
		t.Fatalf("stretchMasterKey() returned error: %v", err)
	}
	stretched, err := NewAes256CbcHmacKey(append(encKey, macKey...))
	if err != nil {
		t.Fatalf("NewAes256CbcHmacKey() returned error: %v", err)
	}

	// V2 user keys are still wrapped by the master key as EncString type 2; only the payload is a COSE key.
	v2UserKey := mustDecodeBase64(t, testXAes256GcmKey)
	wrapped, err := EncryptBytes(v2UserKey, stretched)
	if err != nil {
		t.Fatalf("EncryptBytes() returned error: %v", err)
	}

	userKey, err := DecryptUserKey(wrapped, masterKey)
	if err != nil {
		t.Fatalf("DecryptUserKey() returned error: %v", err)
	}
	if userKey.Algorithm() != SymmetricKeyAlgorithmXAes256Gcm || !bytes.Equal(userKey.Encoded(), v2UserKey) {
		t.Fatal("DecryptUserKey() did not return the wrapped XAES-256-GCM key")
	}
}

func TestLegacyEncryptionRejectsV2Keys(t *testing.T) {
	t.Parallel()

	key, err := ParseSymmetricKey(mustDecodeBase64(t, testXAes256GcmKey))
	if err != nil {
		t.Fatalf("ParseSymmetricKey() returned error: %v", err)
	}

	if _, err = EncryptString("secret", key); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("EncryptString() error = %v, want ErrInvalidKey", err)
	}
	if _, err = DecryptString("2.a|b|c", key); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("DecryptString() error = %v, want ErrInvalidKey", err)
	}
	if _, err = NewFile(key); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("NewFile() error = %v, want ErrInvalidKey", err)
	}
}
