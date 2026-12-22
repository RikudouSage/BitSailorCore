package crypto

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func mustParseSymmetricKey(t *testing.T, encoded string) *SymmetricKey {
	t.Helper()

	key, err := ParseSymmetricKey(mustDecodeBase64(t, encoded))
	if err != nil {
		t.Fatalf("ParseSymmetricKey() returned error: %v", err)
	}
	return key
}

func testXChaChaVectorKey(keyID []byte) *SymmetricKey {
	encKey := make([]byte, 32)
	for i := range encKey {
		encKey[i] = byte(i)
	}

	return &SymmetricKey{
		algorithm: SymmetricKeyAlgorithmXChaCha20Poly1305,
		encKey:    encKey,
		keyID:     keyID,
	}
}

func sequentialBytes(length int) []byte {
	result := make([]byte, length)
	for i := range result {
		result[i] = byte(i)
	}
	return result
}

// sealTestCoseEncString builds an EncString type 7 using the same AEAD as the decryption code, so
// that cases without an official vector (such as padded UTF-8) can be tested.
func sealTestCoseEncString(t *testing.T, key *SymmetricKey, contentType any, plaintext []byte) string {
	t.Helper()

	algorithm := int64(coseAlgorithmXChaCha20Poly1305)
	if key.algorithm == SymmetricKeyAlgorithmXAes256Gcm {
		algorithm = coseAlgorithmXAes256Gcm
	}
	protected, err := cbor.Marshal(map[int64]any{
		coseHeaderAlgorithm:   algorithm,
		coseHeaderContentType: contentType,
		coseHeaderKeyID:       key.keyID,
	})
	if err != nil {
		t.Fatalf("failed encoding protected header: %v", err)
	}

	aead, err := coseAead(algorithm, key)
	if err != nil {
		t.Fatalf("coseAead() returned error: %v", err)
	}
	nonce := bytes.Repeat([]byte{0x24}, aead.NonceSize())
	aad, err := coseEncrypt0AAD(protected)
	if err != nil {
		t.Fatalf("coseEncrypt0AAD() returned error: %v", err)
	}

	message, err := cbor.Marshal(coseEncrypt0{
		Protected:   protected,
		Unprotected: coseUnprotectedHeader{IV: nonce},
		Ciphertext:  aead.Seal(nil, nonce, plaintext, aad),
	})
	if err != nil {
		t.Fatalf("failed encoding COSE message: %v", err)
	}

	return "7." + base64.StdEncoding.EncodeToString(message)
}

func TestDecryptBytesXChaCha20Poly1305Vector(t *testing.T) {
	t.Parallel()

	encrypted := "7." + base64.StdEncoding.EncodeToString(testXChaCha20Poly1305CoseEncrypt0)
	decrypted, err := DecryptBytes(encrypted, testXChaChaVectorKey(sequentialBytes(16)))
	if err != nil {
		t.Fatalf("DecryptBytes() returned error: %v", err)
	}
	if string(decrypted) != "Message test vector" {
		t.Fatalf("DecryptBytes() = %q", decrypted)
	}
}

func TestDecryptBytesTaggedCoseEncrypt0(t *testing.T) {
	t.Parallel()

	tagged, err := cbor.Marshal(cbor.RawTag{Number: coseEncrypt0Tag, Content: testXChaCha20Poly1305CoseEncrypt0})
	if err != nil {
		t.Fatalf("failed tagging COSE message: %v", err)
	}

	decrypted, err := DecryptBytes("7."+base64.StdEncoding.EncodeToString(tagged), testXChaChaVectorKey(sequentialBytes(16)))
	if err != nil {
		t.Fatalf("DecryptBytes() returned error: %v", err)
	}
	if string(decrypted) != "Message test vector" {
		t.Fatalf("DecryptBytes() = %q", decrypted)
	}
}

func TestDecryptBytesV2AccountPrivateKey(t *testing.T) {
	t.Parallel()

	userKey := mustParseSymmetricKey(t, testV2AccountUserKey)
	privateKeyBytes, err := DecryptBytes(testV2AccountPrivateKey, userKey)
	if err != nil {
		t.Fatalf("DecryptBytes() returned error: %v", err)
	}
	if _, err = ParseRSAPrivateKey(privateKeyBytes); err != nil {
		t.Fatalf("ParseRSAPrivateKey() returned error: %v", err)
	}
}

func TestDecryptStringPaddedUtf8(t *testing.T) {
	t.Parallel()

	for _, encoded := range []string{testXChaCha20Poly1305Key, testXAes256GcmKey} {
		key := mustParseSymmetricKey(t, encoded)
		for _, plaintext := range []string{"", "short", "exactly thirty-two bytes long!!!", "a longer secret that spans more than one padding block"} {
			padded := padBytes([]byte(plaintext), 32*(1+len(plaintext)/32))
			encrypted := sealTestCoseEncString(t, key, contentTypePaddedUtf8, padded)

			decrypted, err := DecryptString(encrypted, key)
			if err != nil {
				t.Fatalf("%s: DecryptString() returned error: %v", key, err)
			}
			if decrypted != plaintext {
				t.Fatalf("%s: DecryptString() = %q, want %q", key, decrypted, plaintext)
			}
		}
	}
}

func TestDecryptBytesCoseRejections(t *testing.T) {
	t.Parallel()

	vector := "7." + base64.StdEncoding.EncodeToString(testXChaCha20Poly1305CoseEncrypt0)
	tampered := bytes.Clone(testXChaCha20Poly1305CoseEncrypt0)
	tampered[len(tampered)-1] ^= 1

	tests := []struct {
		name      string
		encrypted string
		key       *SymmetricKey
		want      error
	}{
		{name: "wrong key id", encrypted: vector, key: testXChaChaVectorKey(bytes.Repeat([]byte{1}, 16)), want: ErrInvalidKey},
		{name: "wrong key type", encrypted: vector, key: mustParseSymmetricKey(t, testXAes256GcmKey), want: ErrInvalidKey},
		{name: "legacy key", encrypted: vector, key: mustParseSymmetricKey(t, testLegacyKey), want: ErrInvalidKey},
		{name: "unsupported algorithm", encrypted: testAes256CbcHmacCoseEncString, key: mustParseSymmetricKey(t, testLegacyKey), want: ErrUnsupportedEncryption},
		{name: "invalid base64", encrypted: "7.!!!", key: testXChaChaVectorKey(sequentialBytes(16)), want: ErrInvalidEncryptedString},
		{name: "extra parts", encrypted: vector + "|AAAA", key: testXChaChaVectorKey(sequentialBytes(16)), want: ErrInvalidEncryptedString},
		{name: "not cose", encrypted: "7.AAAA", key: testXChaChaVectorKey(sequentialBytes(16)), want: ErrInvalidEncryptedString},
		{name: "nil key", encrypted: vector, key: nil, want: ErrInvalidKey},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if _, err := DecryptBytes(test.encrypted, test.key); !errors.Is(err, test.want) {
				t.Fatalf("DecryptBytes() error = %v, want %v", err, test.want)
			}
		})
	}

	t.Run("tampered ciphertext", func(t *testing.T) {
		t.Parallel()

		encrypted := "7." + base64.StdEncoding.EncodeToString(tampered)
		if _, err := DecryptBytes(encrypted, testXChaChaVectorKey(sequentialBytes(16))); err == nil {
			t.Fatal("DecryptBytes() succeeded for tampered ciphertext")
		}
	})
}
