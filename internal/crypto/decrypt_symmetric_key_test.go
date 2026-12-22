package crypto

import (
	"bytes"
	"errors"
	"testing"
)

func TestDecryptSymmetricKeyXAes256GcmVector(t *testing.T) {
	t.Parallel()

	wrappingKey := mustParseSymmetricKey(t, testXAes256GcmKey)
	key, err := DecryptSymmetricKey(testXAes256GcmWrappedLegacy, wrappingKey)
	if err != nil {
		t.Fatalf("DecryptSymmetricKey() returned error: %v", err)
	}
	if key.Algorithm() != SymmetricKeyAlgorithmAes256CbcHmac || !bytes.Equal(key.Encoded(), mustDecodeBase64(t, testKeyToSeal)) {
		t.Fatal("DecryptSymmetricKey() did not return the expected key")
	}
}

func TestDecryptSymmetricKeyCoseKeyContent(t *testing.T) {
	t.Parallel()

	wrappingKey := mustParseSymmetricKey(t, testXAes256GcmKey)
	wrapped := mustParseSymmetricKey(t, testXChaCha20Poly1305Key)
	rawCoseKey, err := unpadKey(wrapped.Encoded())
	if err != nil {
		t.Fatalf("unpadKey() returned error: %v", err)
	}
	encrypted := sealTestCoseEncString(t, wrappingKey, uint64(coapContentFormatCoseKey), rawCoseKey)

	key, err := DecryptSymmetricKey(encrypted, wrappingKey)
	if err != nil {
		t.Fatalf("DecryptSymmetricKey() returned error: %v", err)
	}
	if !key.Equal(wrapped) {
		t.Fatal("DecryptSymmetricKey() did not return the wrapped key")
	}
}

func TestDecryptSymmetricKeyRejectsNonKeyContent(t *testing.T) {
	t.Parallel()

	key := mustParseSymmetricKey(t, testXAes256GcmKey)
	encrypted := sealTestCoseEncString(t, key, uint64(coapContentFormatOctetStream), bytes.Repeat([]byte{1}, 64))
	if _, err := DecryptSymmetricKey(encrypted, key); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("DecryptSymmetricKey() error = %v, want ErrInvalidKey", err)
	}
}
