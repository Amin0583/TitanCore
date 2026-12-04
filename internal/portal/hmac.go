package portal

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"time"
)

const (
	HeaderTimestamp = "X-Titan-Portal-Ts"
	HeaderSignature = "X-Titan-Portal-Sig"
	maxSkewSeconds  = 60
)

// SignRequest attaches an HMAC-SHA256 signature over timestamp + method + path + body.
func SignRequest(secret []byte, method, path string, body []byte, now time.Time) (ts, sig string) {
	ts = strconv.FormatInt(now.UTC().Unix(), 10)
	sig = computeMAC(secret, ts, method, path, body)
	return ts, sig
}

// VerifyRequest validates the internal portal HMAC signature and replay timestamp window.
func VerifyRequest(secret []byte, r *http.Request, body []byte, now time.Time) error {
	if len(secret) == 0 {
		return errors.New("portal shared secret not configured")
	}
	tsStr := r.Header.Get(HeaderTimestamp)
	sigHex := r.Header.Get(HeaderSignature)
	if tsStr == "" || sigHex == "" {
		return errors.New("missing portal HMAC headers")
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return errors.New("invalid portal timestamp")
	}
	diff := now.UTC().Unix() - ts
	if diff < -maxSkewSeconds || diff > maxSkewSeconds {
		return errors.New("portal signature timestamp expired")
	}
	expected := computeMAC(secret, tsStr, r.Method, r.URL.Path, body)
	gotBytes, err := hex.DecodeString(sigHex)
	expBytes, _ := hex.DecodeString(expected)
	if err != nil || !hmac.Equal(gotBytes, expBytes) {
		return errors.New("invalid portal HMAC signature")
	}
	return nil
}

func computeMAC(secret []byte, ts, method, path string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(ts))
	mac.Write([]byte("\n"))
	mac.Write([]byte(method))
	mac.Write([]byte("\n"))
	mac.Write([]byte(path))
	mac.Write([]byte("\n"))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}
