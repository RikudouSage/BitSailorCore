package crypto

import (
	"crypto/sha256"
	"encoding/base64"

	"golang.org/x/crypto/pbkdf2"
)

func DeriveSendPassword(password string, seed []byte) string {
	hash := pbkdf2.Key(
		[]byte(password),
		seed,
		100_000,
		32,
		sha256.New,
	)

	return base64.StdEncoding.EncodeToString(hash)
}
