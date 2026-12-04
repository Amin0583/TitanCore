package ssl

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/titancore/titancore/internal/db"
)

type proxyFallbackTestIssuer struct {
	directFail bool
	lastProxy  string
}

func (p *proxyFallbackTestIssuer) IssueHTTP01(_ context.Context, domain, proxyURL string, setChallenge func(string, string)) ([]byte, []byte, time.Time, error) {
	p.lastProxy = proxyURL
	if p.directFail && proxyURL == "" {
		return nil, nil, time.Time{}, errors.New("direct acme connection reset")
	}
	if setChallenge != nil {
		setChallenge("tok-"+domain, "auth-val")
	}
	return generateSelfSignedCert(domain, 90*24*time.Hour)
}

func TestSSLIssuanceProxyFallbackAutoRenewAndCustomPEM(t *testing.T) {
	ctx := context.Background()
	ds := db.NewMemoryStore()
	defer ds.Close()

	svc := NewService(ds, []byte("0123456789abcdef0123456789abcdef"))
	issuer := &proxyFallbackTestIssuer{directFail: true}
	svc.SetIssuer(issuer)

	d1, err := svc.AddDomain(ctx, "sub1.example.com", "shared_sub", nil, true)
	if err != nil {
		t.Fatalf("AddDomain failed: %v", err)
	}
	issued, usedFallback, err := svc.IssueOrRenew(ctx, d1.ID, "")
	if err != nil || !usedFallback || issued.Status != "active" {
		t.Fatalf("expected outbound proxy fallback success, got err=%v fallback=%v status=%s", err, usedFallback, issued.Status)
	}
	if _, ok := svc.LookupHTTP01Challenge("tok-sub1.example.com"); !ok {
		t.Fatalf("expected HTTP-01 challenge token registered")
	}

	// Simulate certificate expiring in 10 days -> background CheckAndRenewDue must renew automatically!
	soon := time.Now().UTC().Add(10 * 24 * time.Hour)
	issued.ExpiresAt = &soon
	_ = ds.UpdateDomainSSL(ctx, issued)
	renewed, err := svc.CheckAndRenewDue(ctx, time.Now().UTC())
	if err != nil || renewed != 1 {
		t.Fatalf("expected 1 background auto-renewal, got %d err=%v", renewed, err)
	}

	// Custom PEM / Cloudflare Origin Cert validation & default shared_sub switch
	d2, _ := svc.AddDomain(ctx, "sub2.example.com", "shared_sub", nil, false)
	certPEM, keyPEM, _, _ := generateSelfSignedCert("sub2.example.com", 3650*24*time.Hour)
	uploaded, err := svc.UploadCustomPEM(ctx, d2.ID, certPEM, keyPEM)
	if err != nil || uploaded.Provider != "custom_pem" || uploaded.Status != "active" {
		t.Fatalf("UploadCustomPEM failed: %v %+v", err, uploaded)
	}
	if err := ds.SetDefaultSharedSubDomain(ctx, d2.ID); err != nil {
		t.Fatalf("SetDefaultSharedSubDomain failed: %v", err)
	}
	all, _ := ds.ListDomainsSSL(ctx)
	for _, item := range all {
		if item.ID == d1.ID && item.IsDefaultSub {
			t.Fatalf("expected d1 default cleared")
		}
		if item.ID == d2.ID && !item.IsDefaultSub {
			t.Fatalf("expected d2 default set")
		}
	}
}
