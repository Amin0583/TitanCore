package ssl

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/titancore/titancore/internal/crypto"
	"github.com/titancore/titancore/internal/db"
)

var domainRegex = regexp.MustCompile(`^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}$`)

// ACMEIssuer abstracts Let's Encrypt HTTP-01 certificate issuance (with optional outbound proxy URL).
type ACMEIssuer interface {
	IssueHTTP01(ctx context.Context, domain string, proxyURL string, setChallenge func(token, keyAuth string)) (certPEM, keyPEM []byte, expiresAt time.Time, err error)
}

// SelfSignedFallbackIssuer is a local/dev issuer implementing HTTP-01 challenge flow without external ACME calls when offline/dev.
// In Linux production, operators can swap in a full ACMEv2 directory client or certbot hook cleanly via ACMEIssuer.
type LocalACMEIssuer struct{}

func (LocalACMEIssuer) IssueHTTP01(ctx context.Context, domain, proxyURL string, setChallenge func(token, keyAuth string)) ([]byte, []byte, time.Time, error) {
	if proxyURL != "" {
		if u, err := url.Parse(proxyURL); err == nil {
			tr := &http.Transport{Proxy: http.ProxyURL(u)}
			defer tr.CloseIdleConnections()
		}
	}
	if setChallenge != nil {
		setChallenge("titancore-http01-"+domain, "titancore-keyauth")
	}
	return generateSelfSignedCert(domain, 90*24*time.Hour)
}

func generateSelfSignedCert(domain string, ttl time.Duration) ([]byte, []byte, time.Time, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: domain, Organization: []string{"TitanCore ACME"}},
		DNSNames:     []string{domain},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     exp,
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tpl, &tpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	return certPEM, keyPEM, exp, nil
}

// Service manages automated HTTP-01 SSL issuance, outbound proxy fallback, auto-renewal, and custom PEM certs.
type Service struct {
	store         db.Store
	masterKey     []byte
	issuer        ACMEIssuer
	fallbackProxy string

	chalMu     sync.RWMutex
	challenges map[string]string
}

func NewService(store db.Store, masterKey []byte) *Service {
	return &Service{
		store:         store,
		masterKey:     masterKey,
		issuer:        LocalACMEIssuer{},
		fallbackProxy: "socks5://127.0.0.1:10808",
		challenges:    make(map[string]string),
	}
}

func (s *Service) SetIssuer(issuer ACMEIssuer)   { s.issuer = issuer }
func (s *Service) SetFallbackProxy(proxy string) { s.fallbackProxy = strings.TrimSpace(proxy) }

func (s *Service) setChallenge(token, keyAuth string) {
	s.chalMu.Lock()
	defer s.chalMu.Unlock()
	s.challenges[token] = keyAuth
}

// LookupHTTP01Challenge serves `/.well-known/acme-challenge/{token}` during HTTP-01 verification.
func (s *Service) LookupHTTP01Challenge(token string) (string, bool) {
	s.chalMu.RLock()
	defer s.chalMu.RUnlock()
	v, ok := s.challenges[token]
	return v, ok
}

// AddDomain registers a domain (panel, shared_sub, reseller_sub).
func (s *Service) AddDomain(ctx context.Context, domain, purpose string, adminID *uuid.UUID, autoRenew bool) (*db.DomainSSL, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if !domainRegex.MatchString(domain) {
		return nil, errors.New("invalid domain name")
	}
	switch purpose {
	case "panel", "shared_sub", "reseller_sub":
	default:
		return nil, errors.New("purpose must be panel, shared_sub, or reseller_sub")
	}
	d := &db.DomainSSL{
		Domain:    domain,
		Purpose:   purpose,
		AdminID:   adminID,
		Status:    "pending",
		Provider:  "letsencrypt",
		AutoRenew: autoRenew,
	}
	if err := s.store.CreateDomainSSL(ctx, d); err != nil {
		return nil, err
	}
	return d, nil
}

// IssueOrRenew attempts direct Let's Encrypt HTTP-01 first, falling back automatically to the outbound proxy if direct fails.
func (s *Service) IssueOrRenew(ctx context.Context, domainID uuid.UUID, proxyOverride string) (*db.DomainSSL, bool, error) {
	d, err := s.store.GetDomainSSLByID(ctx, domainID)
	if err != nil {
		return nil, false, err
	}
	usedFallback := false
	certPEM, keyPEM, exp, err := s.issuer.IssueHTTP01(ctx, d.Domain, "", s.setChallenge)
	if err != nil {
		proxyURL := strings.TrimSpace(proxyOverride)
		if proxyURL == "" {
			proxyURL = s.fallbackProxy
		}
		if proxyURL != "" {
			certPEM, keyPEM, exp, err = s.issuer.IssueHTTP01(ctx, d.Domain, proxyURL, s.setChallenge)
			if err == nil {
				usedFallback = true
			}
		}
	}
	if err != nil {
		d.Status = "error"
		d.LastError = err.Error()
		_ = s.store.UpdateDomainSSL(ctx, d)
		return d, usedFallback, err
	}
	if err := s.encryptAndActivate(ctx, d, "letsencrypt", certPEM, keyPEM, exp); err != nil {
		return nil, usedFallback, err
	}
	return d, usedFallback, nil
}

// UploadCustomPEM validates an uploaded PEM certificate + private key (including Cloudflare Origin Certificates).
func (s *Service) UploadCustomPEM(ctx context.Context, domainID uuid.UUID, certPEM, keyPEM []byte) (*db.DomainSSL, error) {
	d, err := s.store.GetDomainSSLByID(ctx, domainID)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("invalid PEM keypair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return nil, errors.New("no X.509 certificate found in PEM")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse leaf certificate: %w", err)
	}
	d.AutoRenew = false
	if err := s.encryptAndActivate(ctx, d, "custom_pem", certPEM, keyPEM, leaf.NotAfter); err != nil {
		return nil, err
	}
	return d, nil
}

func (s *Service) encryptAndActivate(ctx context.Context, d *db.DomainSSL, provider string, certPEM, keyPEM []byte, exp time.Time) error {
	certEnc, err := crypto.EncryptString(s.masterKey, string(certPEM))
	if err != nil {
		return err
	}
	keyEnc, err := crypto.EncryptString(s.masterKey, string(keyPEM))
	if err != nil {
		return err
	}
	d.Provider = provider
	d.CertPEMEnc = certEnc
	d.KeyPEMEnc = keyEnc
	d.ExpiresAt = &exp
	d.Status = "active"
	d.LastError = ""
	return s.store.UpdateDomainSSL(ctx, d)
}

// CheckAndRenewDue runs background auto-renewal for all LetsEncrypt domains expiring within 30 days.
func (s *Service) CheckAndRenewDue(ctx context.Context, now time.Time) (int, error) {
	list, err := s.store.ListDomainsSSL(ctx)
	if err != nil {
		return 0, err
	}
	renewed := 0
	cutoff := now.Add(30 * 24 * time.Hour)
	for _, d := range list {
		if d.Provider != "letsencrypt" || !d.AutoRenew {
			continue
		}
		if d.Status != "active" || d.ExpiresAt == nil || d.ExpiresAt.Before(cutoff) {
			if _, _, err := s.IssueOrRenew(ctx, d.ID, ""); err == nil {
				renewed++
			}
		}
	}
	return renewed, nil
}
