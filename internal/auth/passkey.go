package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/cache"
	"github.com/titancore/titancore/internal/db"
)

// PasskeyManager handles WebAuthn FIDO2 registration and authentication ceremonies.
type PasskeyManager struct {
	wa    *webauthn.WebAuthn
	store db.Store
	cache cache.Store
}

// NewPasskeyManager initializes WebAuthn relying-party configuration.
func NewPasskeyManager(rpID string, origins []string, store db.Store, cacheStore cache.Store) (*PasskeyManager, error) {
	if rpID == "" {
		rpID = "localhost"
	}
	if len(origins) == 0 {
		origins = []string{"http://localhost:5173"}
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPDisplayName: "TitanCore TITAN VPN",
		RPID:          rpID,
		RPOrigins:     origins,
	})
	if err != nil {
		return nil, err
	}
	return &PasskeyManager{wa: wa, store: store, cache: cacheStore}, nil
}

type waUser struct {
	admin db.Admin
	creds []webauthn.Credential
}

func (u waUser) WebAuthnID() []byte                         { return u.admin.ID[:] }
func (u waUser) WebAuthnName() string                       { return u.admin.Username }
func (u waUser) WebAuthnDisplayName() string                { return u.admin.Username }
func (u waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func toWebAuthnCreds(pks []db.AdminPasskey) []webauthn.Credential {
	out := make([]webauthn.Credential, 0, len(pks))
	for _, pk := range pks {
		transports := make([]protocol.AuthenticatorTransport, 0, len(pk.Transports))
		for _, t := range pk.Transports {
			transports = append(transports, protocol.AuthenticatorTransport(t))
		}
		out = append(out, webauthn.Credential{
			ID:              pk.CredentialID,
			PublicKey:       pk.PublicKey,
			AttestationType: pk.AttestationType,
			Transport:       transports,
			Flags: webauthn.CredentialFlags{
				BackupEligible: pk.BackupEligible,
				BackupState:    pk.BackupState,
			},
			Authenticator: webauthn.Authenticator{
				AAGUID:    pk.AAGUID,
				SignCount: pk.SignCount,
			},
		})
	}
	return out
}

// BeginRegistration generates WebAuthn attestation options and saves the ceremony state in cache.
func (pm *PasskeyManager) BeginRegistration(ctx context.Context, admin *db.Admin) (*protocol.CredentialCreation, string, error) {
	pks, err := pm.store.ListPasskeysByAdmin(ctx, admin.ID)
	if err != nil {
		return nil, "", err
	}
	u := waUser{admin: *admin, creds: toWebAuthnCreds(pks)}
	options, session, err := pm.wa.BeginRegistration(u)
	if err != nil {
		return nil, "", err
	}
	raw, err := json.Marshal(session)
	if err != nil {
		return nil, "", err
	}
	sessionID := uuid.NewString()
	if err := pm.cache.Set(ctx, "webauthn:reg:"+sessionID, string(raw), 5*time.Minute); err != nil {
		return nil, "", err
	}
	return options, sessionID, nil
}

// FinishRegistration verifies the client attestation and persists the new Passkey credential.
func (pm *PasskeyManager) FinishRegistration(ctx context.Context, admin *db.Admin, sessionID, name string, r *http.Request) (*db.AdminPasskey, error) {
	raw, err := pm.cache.Get(ctx, "webauthn:reg:"+sessionID)
	if err != nil {
		return nil, errors.New("passkey registration session expired or invalid")
	}
	_ = pm.cache.Del(ctx, "webauthn:reg:"+sessionID)

	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(raw), &session); err != nil {
		return nil, err
	}
	pks, err := pm.store.ListPasskeysByAdmin(ctx, admin.ID)
	if err != nil {
		return nil, err
	}
	u := waUser{admin: *admin, creds: toWebAuthnCreds(pks)}
	cred, err := pm.wa.FinishRegistration(u, session, r)
	if err != nil {
		return nil, err
	}
	if name == "" {
		name = "Passkey"
	}
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	pk := &db.AdminPasskey{
		AdminID:         admin.ID,
		CredentialID:    cred.ID,
		PublicKey:       cred.PublicKey,
		AttestationType: cred.AttestationType,
		AAGUID:          cred.Authenticator.AAGUID,
		SignCount:       cred.Authenticator.SignCount,
		Transports:      transports,
		BackupEligible:  cred.Flags.BackupEligible,
		BackupState:     cred.Flags.BackupState,
		Name:            name,
	}
	if err := pm.store.CreatePasskey(ctx, pk); err != nil {
		return nil, err
	}
	return pk, nil
}

// BeginLogin starts a WebAuthn assertion ceremony for a given username.
func (pm *PasskeyManager) BeginLogin(ctx context.Context, username string) (*protocol.CredentialAssertion, string, error) {
	admin, err := pm.store.GetAdminByUsername(ctx, username)
	if err != nil || !admin.IsActive {
		return nil, "", errors.New("invalid user or no passkeys registered")
	}
	pks, err := pm.store.ListPasskeysByAdmin(ctx, admin.ID)
	if err != nil || len(pks) == 0 {
		return nil, "", errors.New("no passkeys registered for this account")
	}
	u := waUser{admin: *admin, creds: toWebAuthnCreds(pks)}
	options, session, err := pm.wa.BeginLogin(u)
	if err != nil {
		return nil, "", err
	}
	raw, err := json.Marshal(session)
	if err != nil {
		return nil, "", err
	}
	sessionID := uuid.NewString()
	if err := pm.cache.Set(ctx, "webauthn:login:"+sessionID, admin.Username+"|"+string(raw), 5*time.Minute); err != nil {
		return nil, "", err
	}
	return options, sessionID, nil
}

// FinishLogin verifies a WebAuthn assertion and returns the authenticated admin.
func (pm *PasskeyManager) FinishLogin(ctx context.Context, sessionID string, r *http.Request) (*db.Admin, error) {
	raw, err := pm.cache.Get(ctx, "webauthn:login:"+sessionID)
	if err != nil {
		return nil, errors.New("passkey login session expired or invalid")
	}
	_ = pm.cache.Del(ctx, "webauthn:login:"+sessionID)

	sep := -1
	for i := 0; i < len(raw); i++ {
		if raw[i] == '|' {
			sep = i
			break
		}
	}
	if sep <= 0 {
		return nil, errors.New("corrupt passkey session")
	}
	username := raw[:sep]
	sessionJSON := raw[sep+1:]

	var session webauthn.SessionData
	if err := json.Unmarshal([]byte(sessionJSON), &session); err != nil {
		return nil, err
	}
	admin, err := pm.store.GetAdminByUsername(ctx, username)
	if err != nil || !admin.IsActive {
		return nil, errors.New("account disabled or missing")
	}
	pks, err := pm.store.ListPasskeysByAdmin(ctx, admin.ID)
	if err != nil {
		return nil, err
	}
	u := waUser{admin: *admin, creds: toWebAuthnCreds(pks)}
	cred, err := pm.wa.FinishLogin(u, session, r)
	if err != nil {
		return nil, err
	}
	if pk, err := pm.store.GetPasskeyByCredentialID(ctx, cred.ID); err == nil {
		_ = pm.store.UpdatePasskeySignCount(ctx, pk.ID, cred.Authenticator.SignCount)
	}
	return admin, nil
}
