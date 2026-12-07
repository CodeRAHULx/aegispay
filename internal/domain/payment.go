package domain

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Decision represents the outcome of the fraud and security evaluation pipeline.
type Decision string

const (
	DecisionAllow     Decision = "ALLOW"
	DecisionChallenge Decision = "CHALLENGE"
	DecisionBlock     Decision = "BLOCK"
)

// SecurityLayerTrace records the result and timing of an individual security layer.
type SecurityLayerTrace struct {
	Layer      string `json:"layer"`
	Status     string `json:"status"`
	Detail     string `json:"detail"`
	DurationMs int64  `json:"duration_ms"`
}

// AuthorizeRequest represents an incoming payment authorization request.
type AuthorizeRequest struct {
	MerchantID  string            `json:"merchant_id"`
	AmountCents int64             `json:"amount_cents"`
	Currency    string            `json:"currency"`
	CardNumber  string            `json:"card_number"`
	CardCountry string            `json:"card_country,omitempty"`
	IPCountry   string            `json:"ip_country,omitempty"`
	CustomerRef string            `json:"customer_ref,omitempty"`
	WebhookURL  string            `json:"webhook_url,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// Validate checks structural and semantic constraints on a payment authorization request.
func (r AuthorizeRequest) Validate() error {
	if strings.TrimSpace(r.MerchantID) == "" {
		return errors.New("merchant_id is required")
	}
	if r.AmountCents <= 0 || r.AmountCents > 100_000_000 {
		return fmt.Errorf("amount_cents must be between 1 and 100000000, got %d", r.AmountCents)
	}
	cur := strings.ToUpper(strings.TrimSpace(r.Currency))
	if len(cur) != 3 {
		return errors.New("currency must be a 3-letter ISO-4217 code")
	}
	digits := digitsOnly(r.CardNumber)
	if len(digits) < 12 || len(digits) > 19 {
		return errors.New("card_number must contain between 12 and 19 digits")
	}
	if r.WebhookURL != "" {
		u, err := url.ParseRequestURI(r.WebhookURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return errors.New("webhook_url must be a valid http or https URL")
		}
	}
	return nil
}

// FraudSignal explains a single risk rule that contributed to the score.
type FraudSignal struct {
	Rule   string `json:"rule"`
	Score  int    `json:"score"`
	Reason string `json:"reason"`
}

// AuthorizeResponse is returned to the caller and cached for idempotency replays.
type AuthorizeResponse struct {
	TransactionID   string               `json:"transaction_id"`
	Status          string               `json:"status"`
	Decision        Decision             `json:"decision"`
	RiskScore       int                  `json:"risk_score"`
	Signals         []FraudSignal        `json:"signals,omitempty"`
	AmountCents     int64                `json:"amount_cents"`
	Currency        string               `json:"currency"`
	CardToken       string               `json:"card_token"`
	MaskedPAN       string               `json:"masked_pan"`
	CardBrand       string               `json:"card_brand"`
	IdempotencyKey  string               `json:"idempotency_key,omitempty"`
	WebhookQueued   bool                 `json:"webhook_queued"`
	WebhookEventID  string               `json:"webhook_event_id,omitempty"`
	SecurityLayers  []SecurityLayerTrace `json:"security_layers"`
	ProcessedAt     time.Time            `json:"processed_at"`
	ProcessingTimeM int64                `json:"processing_time_ms"`
}

// PaymentRecord stores the non-sensitive summary of an authorized/blocked payment.
type PaymentRecord struct {
	TransactionID string    `json:"transaction_id"`
	MerchantID    string    `json:"merchant_id"`
	AmountCents   int64     `json:"amount_cents"`
	Currency      string    `json:"currency"`
	CardToken     string    `json:"card_token"`
	MaskedPAN     string    `json:"masked_pan"`
	Decision      Decision  `json:"decision"`
	RiskScore     int       `json:"risk_score"`
	CreatedAt     time.Time `json:"created_at"`
}

func digitsOnly(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
