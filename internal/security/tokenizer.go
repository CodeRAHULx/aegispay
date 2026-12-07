package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

var ErrInvalidPAN = errors.New("card number failed Luhn checksum validation")

// TokenizedCard holds non-PCI-sensitive card metadata derived from a PAN.
type TokenizedCard struct {
	Token     string
	MaskedPAN string
	BIN       string
	Last4     string
	Brand     string
}

// TokenizePAN validates a card number using the Luhn algorithm, extracts BIN/Last4,
// identifies the card network, and derives a deterministic HMAC-SHA256 token.
// Raw PAN digits are never retained in the returned struct.
func TokenizePAN(rawPAN string, tokenSecret string) (TokenizedCard, error) {
	pan := normalizeDigits(rawPAN)
	if len(pan) < 12 || len(pan) > 19 || !LuhnValid(pan) {
		return TokenizedCard{}, ErrInvalidPAN
	}

	bin := pan[:6]
	last4 := pan[len(pan)-4:]
	masked := bin + strings.Repeat("*", len(pan)-10) + last4

	mac := hmac.New(sha256.New, []byte(tokenSecret))
	mac.Write([]byte(pan))
	digest := hex.EncodeToString(mac.Sum(nil))

	return TokenizedCard{
		Token:     "tok_" + digest[:24],
		MaskedPAN: masked,
		BIN:       bin,
		Last4:     last4,
		Brand:     detectBrand(pan),
	}, nil
}

// LuhnValid verifies a numeric PAN string using the Luhn mod-10 checksum.
func LuhnValid(digits string) bool {
	if len(digits) < 12 {
		return false
	}
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		ch := digits[i]
		if ch < '0' || ch > '9' {
			return false
		}
		d := int(ch - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// RedactString masks sensitive tokens in logs, keeping at most prefix/suffix hints.
func RedactString(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "..." + s[len(s)-4:]
}

func normalizeDigits(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func detectBrand(pan string) string {
	switch {
	case strings.HasPrefix(pan, "4"):
		return "VISA"
	case strings.HasPrefix(pan, "51"), strings.HasPrefix(pan, "52"), strings.HasPrefix(pan, "53"), strings.HasPrefix(pan, "54"), strings.HasPrefix(pan, "55"):
		return "MASTERCARD"
	case strings.HasPrefix(pan, "34"), strings.HasPrefix(pan, "37"):
		return "AMEX"
	case strings.HasPrefix(pan, "60"), strings.HasPrefix(pan, "65"):
		return "RUPAY/DISCOVER"
	default:
		return "CARD"
	}
}
