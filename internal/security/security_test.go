package security

import (
	"testing"
	"time"
)

func TestTokenizePAN(t *testing.T) {
	card, err := TokenizePAN("4242-4242-4242-4242", "secret-key")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if card.Brand != "VISA" || card.Last4 != "4242" || card.BIN != "424242" {
		t.Fatalf("unexpected metadata: %+v", card)
	}
	if card.MaskedPAN != "424242******4242" {
		t.Fatalf("unexpected mask: %s", card.MaskedPAN)
	}

	// Deterministic for same PAN + secret
	card2, _ := TokenizePAN("4242424242424242", "secret-key")
	if card.Token != card2.Token {
		t.Fatalf("expected deterministic token, got %s vs %s", card.Token, card2.Token)
	}

	// Invalid Luhn must fail
	if _, err := TokenizePAN("4242424242424243", "secret-key"); err == nil {
		t.Fatal("expected Luhn failure")
	}
}

func TestSignAndVerifyPayload(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	payload := []byte(`{"amount_cents":4990}`)
	ts, sig := SignPayload("whsec_test", now, payload)

	if err := VerifyPayload("whsec_test", ts, sig, payload, now.Add(30*time.Second), 5*time.Minute); err != nil {
		t.Fatalf("expected valid signature, got %v", err)
	}
	if err := VerifyPayload("whsec_test", ts, sig, []byte(`{"amount_cents":9999}`), now, 5*time.Minute); err == nil {
		t.Fatal("expected tampered payload to fail verification")
	}
	if err := VerifyPayload("whsec_test", ts, sig, payload, now.Add(10*time.Minute), 5*time.Minute); err == nil {
		t.Fatal("expected expired timestamp to fail replay window")
	}
}

func BenchmarkTokenizePAN(b *testing.B) {
	for b.Loop() {
		_, err := TokenizePAN("4242424242424242", "bench-secret")
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSignAndVerify(b *testing.B) {
	now := time.Now().UTC()
	payload := []byte(`{"merchant_id":"merch_1","amount_cents":4990}`)
	for b.Loop() {
		ts, sig := SignPayload("bench-secret", now, payload)
		if err := VerifyPayload("bench-secret", ts, sig, payload, now, 5*time.Minute); err != nil {
			b.Fatal(err)
		}
	}
}
