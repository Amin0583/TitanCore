package auth

import (
	"errors"

	"github.com/pquerna/otp/totp"
	"github.com/titancore/titancore/internal/crypto"
)

// TOTPSetup holds a newly generated TOTP secret and provisioning URI.
type TOTPSetup struct {
	Secret string `json:"secret"`
	OTPURL string `json:"otp_url"`
	Issuer string `json:"issuer"`
}

// GenerateTOTP generates a fresh TOTP secret for an admin account.
func GenerateTOTP(username string) (*TOTPSetup, error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "TitanCore",
		AccountName: username,
	})
	if err != nil {
		return nil, err
	}
	return &TOTPSetup{
		Secret: key.Secret(),
		OTPURL: key.URL(),
		Issuer: "TitanCore",
	}, nil
}

// EncryptTOTPSecret encrypts the base32 TOTP secret using AES-256-GCM.
func EncryptTOTPSecret(masterKey []byte, secret string) (string, error) {
	if secret == "" {
		return "", errors.New("empty totp secret")
	}
	return crypto.EncryptString(masterKey, secret)
}

// VerifyTOTPCode decrypts the stored secret and checks a 6-digit TOTP code.
func VerifyTOTPCode(masterKey []byte, encSecret, code string) bool {
	if encSecret == "" || code == "" {
		return false
	}
	plain, err := crypto.DecryptString(masterKey, encSecret)
	if err != nil {
		return false
	}
	return totp.Validate(code, plain)
}
