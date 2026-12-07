package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var (
	ErrMissingSignature = errors.New("missing signature or timestamp header")
	ErrInvalidTimestamp = errors.New("invalid signature timestamp")
	ErrExpiredTimestamp = errors.New("signature timestamp outside replay window")
	ErrSignatureMismatch = errors.New("hmac signature verification failed")
)

// SignPayload creates an HMAC-SHA256 signature over "<unix_ts>.<payload>".
func SignPayload(secret string, ts time.Time, payload []byte) (timestamp string, signature string) {
	tsStr := strconv.FormatInt(ts.UTC().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(tsStr))
	mac.Write([]byte("."))
	mac.Write(payload)
	sig := "v1=" + hex.EncodeToString(mac.Sum(nil))
	return tsStr, sig
}

// VerifyPayload validates an HMAC-SHA256 signature using constant-time comparison
// and enforces a replay-attack timestamp window.
func VerifyPayload(secret, tsHeader, sigHeader string, payload []byte, now time.Time, maxSkew time.Duration) error {
	if strings.TrimSpace(tsHeader) == "" || strings.TrimSpace(sigHeader) == "" {
		return ErrMissingSignature
	}
	unixTS, err := strconv.ParseInt(strings.TrimSpace(tsHeader), 10, 64)
	if err != nil {
		return ErrInvalidTimestamp
	}

	reqTime := time.Unix(unixTS, 0).UTC()
	diff := now.UTC().Sub(reqTime)
	if diff < 0 {
		diff = -diff
	}
	if diff > maxSkew {
		return fmt.Errorf("%w: skew=%s max=%s", ErrExpiredTimestamp, diff.Round(time.Second), maxSkew)
	}

	_, expected := SignPayload(secret, reqTime, payload)
	provided := strings.TrimSpace(sigHeader)
	if len(provided) != len(expected) {
		return ErrSignatureMismatch
	}
	if subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
		return ErrSignatureMismatch
	}
	return nil
}

// HashBody computes a deterministic SHA-256 hex digest for request body fingerprinting.
func HashBody(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}
