package bitwarden

import (
	"context"
	"fmt"
	"net/http"

	"github.com/google/uuid"
	"go.chrastecky.dev/bitsailor-core/bitwarden/internal/crypto"
	internalHttp "go.chrastecky.dev/bitsailor-core/bitwarden/internal/http"
	"go.chrastecky.dev/bitsailor-core/bitwarden/result"
)

func (receiver *auth) FetchAuthRequest(ctx context.Context, session *result.Session, id uuid.UUID) (*result.AuthRequest, error) {
	req, err := receiver.request[*result.AuthRequest](
		ctx,
		http.MethodGet,
		internalHttp.UrlWithPath(receiver.apiURL, fmt.Sprintf("/auth-requests/%s", id)),
		nil,
		session,
	)
	if err != nil {
		return nil, fmt.Errorf("failed getting auth request: %w", err)
	}

	return req, nil
}

func (receiver *auth) RespondToAuthRequest(ctx context.Context, session *result.Session, authRequest *result.AuthRequest, approved bool) error {
	if session.Encryption.UserKey == nil {
		return ErrLockedSession
	}

	update := &authRequestUpdateRequest{
		DeviceIdentifier: receiver.deviceID,
		RequestApproved:  approved,
	}
	if approved {
		key, err := crypto.EncryptRSAEncBytes(session.Encryption.UserKey.Encoded(), authRequest.PublicKey)
		if err != nil {
			return fmt.Errorf("failed encrypting user key with request's public key: %w", err)
		}

		update.Key = &key
	}

	resp, err := receiver.request[*result.AuthRequest](
		ctx,
		http.MethodPut,
		internalHttp.UrlWithPath(receiver.apiURL, fmt.Sprintf("/auth-requests/%s", authRequest.ID)),
		update,
		session,
	)
	if err != nil {
		return fmt.Errorf("failed responding to auth request: %w", err)
	}

	if resp.RequestApproved == nil || *resp.RequestApproved != approved {
		return fmt.Errorf("auth request response did not confirm requested approval state")
	}

	return nil
}
