package bitwarden

import (
	"testing"

	"go.chrastecky.dev/bitsailor-core/bitwarden/internal/crypto"
)

func testSymmetricKey(t *testing.T, raw string) *crypto.SymmetricKey {
	t.Helper()

	key, err := crypto.NewAes256CbcHmacKey([]byte(raw))
	if err != nil {
		t.Fatalf("NewAes256CbcHmacKey() returned error: %v", err)
	}
	return key
}
