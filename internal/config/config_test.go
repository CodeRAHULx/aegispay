package config

import "testing"

func TestLoadDefaults(t *testing.T) {
	t.Setenv("PORT", "")
	t.Setenv("AEGIS_DEMO_MODE", "")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("expected default config to validate, got %v", err)
	}
	if cfg.Port != "8080" || !cfg.DemoMode {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

func TestProductionModeRequiresStrongSecrets(t *testing.T) {
	t.Setenv("AEGIS_DEMO_MODE", "false")
	t.Setenv("AEGIS_API_KEY", "short")
	if _, err := Load(); err == nil {
		t.Fatal("expected error for weak API key in non-demo mode")
	}

	t.Setenv("AEGIS_API_KEY", "prod_api_key_with_sufficient_length")
	t.Setenv("AEGIS_WEBHOOK_SECRET", "prod_whsec_with_sufficient_length")
	if _, err := Load(); err != nil {
		t.Fatalf("expected valid prod config, got %v", err)
	}
}
