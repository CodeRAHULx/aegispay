package fraud

import (
	"context"
	"testing"
	"time"

	"github.com/CodeRAHULx/aegispay/internal/domain"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestFraudEngineVelocityAndGeo(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })

	eng := NewEngine(NewRedisVelocityTracker(client, 5*time.Minute))
	ctx := context.Background()

	// Normal transaction -> ALLOW
	eval, err := eng.Evaluate(ctx, Input{
		MerchantID:  "m1",
		AmountCents: 2500,
		Currency:    "USD",
		CardToken:   "tok_abc",
		CardCountry: "US",
		IPCountry:   "US",
		ClientIP:    "1.2.3.4",
	})
	if err != nil {
		t.Fatalf("evaluate failed: %v", err)
	}
	if eval.Decision != domain.DecisionAllow {
		t.Fatalf("expected ALLOW, got %s (score=%d)", eval.Decision, eval.Score)
	}

	// High value + geo mismatch -> BLOCK (5 + 35 + 25 = 65 -> wait add velocity or 3rd attempt)
	for i := 0; i < 4; i++ {
		eval, err = eng.Evaluate(ctx, Input{
			MerchantID:  "m1",
			AmountCents: 750_000,
			Currency:    "USD",
			CardToken:   "tok_abc",
			CardCountry: "US",
			IPCountry:   "RU",
			ClientIP:    "1.2.3.4",
		})
		if err != nil {
			t.Fatalf("evaluate failed: %v", err)
		}
	}
	if eval.Decision != domain.DecisionBlock {
		t.Fatalf("expected BLOCK on velocity+high-value+geo-mismatch, got %s (score=%d)", eval.Decision, eval.Score)
	}
}
