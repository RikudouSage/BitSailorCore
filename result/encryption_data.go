package result

import (
	"github.com/google/uuid"
	"go.chrastecky.dev/bitsailor-core/bitwarden/internal/crypto"
)

type AccountKeys struct {
	PublicKey         *string
	WrappedPrivateKey *string
}

type EncryptionData struct {
	UserKey          *crypto.SymmetricKey               `json:"userKey"`
	OrganizationKeys map[uuid.UUID]*crypto.SymmetricKey `json:"organizationKeys"`

	EncryptedUserKey    *string `json:"encryptedUserKey"`
	EncryptedPrivateKey *string `json:"encryptedPrivateKey"`

	KDFType        crypto.KDFType `json:"kdfType"`
	KDFIterations  int            `json:"kdfIterations"`
	KDFMemory      *int           `json:"kdfMemory"`
	KDFParallelism *int           `json:"kdfParallelism"`
}
