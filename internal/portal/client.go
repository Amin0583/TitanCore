package portal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// MasterClient communicates exclusively with Master's internal HMAC endpoints (zero DB access).
type MasterClient struct {
	baseURL string
	secret  []byte
	http    *http.Client
}

// NewMasterClient constructs an HMAC-authenticated HTTP client targeting Master.
func NewMasterClient(baseURL string, secret []byte) *MasterClient {
	return &MasterClient{
		baseURL: strings.TrimRight(baseURL, "/"),
		secret:  secret,
		http:    &http.Client{Timeout: 8 * time.Second},
	}
}

type HTTPError struct {
	Status     int
	Message    string
	RetryAfter string
}

func (e *HTTPError) Error() string { return e.Message }

func (c *MasterClient) doSigned(ctx context.Context, method, path string, payload any) ([]byte, error) {
	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	ts, sig := SignRequest(c.secret, method, path, body, time.Now().UTC())
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderSignature, sig)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errBody struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &errBody)
		msg := errBody.Error
		if msg == "" {
			msg = fmt.Sprintf("master returned HTTP %d", resp.StatusCode)
		}
		return nil, &HTTPError{
			Status:     resp.StatusCode,
			Message:    msg,
			RetryAfter: resp.Header.Get("Retry-After"),
		}
	}
	return raw, nil
}

func (c *MasterClient) GetSnapshot(ctx context.Context, token string) (*PortalSnapshot, error) {
	raw, err := c.doSigned(ctx, http.MethodGet, "/internal/v1/portal/sub/"+token, nil)
	if err != nil {
		return nil, err
	}
	var snap PortalSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, err
	}
	return &snap, nil
}

func (c *MasterClient) VerifyDownloadPassword(ctx context.Context, token, password, clientIP string) error {
	_, err := c.doSigned(ctx, http.MethodPost, "/internal/v1/portal/sub/"+token+"/verify-password", map[string]string{
		"password":  password,
		"client_ip": clientIP,
	})
	return err
}

func (c *MasterClient) SwitchOutbound(ctx context.Context, token, outboundID string) error {
	_, err := c.doSigned(ctx, http.MethodPost, "/internal/v1/portal/sub/"+token+"/outbound", map[string]string{
		"outbound_id": outboundID,
	})
	return err
}

// IsNotFound reports whether err is a 404 from Master.
func IsNotFound(err error) bool {
	var he *HTTPError
	return errors.As(err, &he) && he.Status == http.StatusNotFound
}
