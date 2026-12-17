package fingerprint

import (
	"testing"

	"yokantest2/internal/models"
)

func TestNormalizeBatchURLKeyIgnoresSchemeAndTrailingSlash(t *testing.T) {
	cases := map[string]string{
		"Example.COM/":              "example.com",
		"https://Example.COM/":      "example.com",
		"http://example.com/app/":   "example.com/app",
		"https://example.com/app?q": "example.com/app?q",
		"http/example.com":          "example.com",
	}

	for raw, want := range cases {
		if got := normalizeBatchURLKey(raw); got != want {
			t.Fatalf("normalizeBatchURLKey(%q)=%q want %q", raw, got, want)
		}
	}
}

func TestBetterFingerprintResultKeepsRicherResult(t *testing.T) {
	current := &models.FingerprintResult{
		URL:          "https://example.com",
		StatusCode:   200,
		Fingerprints: `[{"name":"nginx"}]`,
		ResponseTime: 80,
	}
	candidate := &models.FingerprintResult{
		URL:          "http://example.com",
		StatusCode:   200,
		Fingerprints: `[{"name":"nginx"},{"name":"php"}]`,
		ResponseTime: 120,
	}

	if !betterFingerprintResult(candidate, current) {
		t.Fatalf("expected richer fingerprint result to win")
	}
	if betterFingerprintResult(current, candidate) {
		t.Fatalf("expected poorer fingerprint result not to replace richer result")
	}
}

func TestBetterFingerprintResultFallsBackToHealthyStatus(t *testing.T) {
	current := &models.FingerprintResult{URL: "https://example.com", StatusCode: 503, Fingerprints: `[]`, ResponseTime: 10}
	candidate := &models.FingerprintResult{URL: "http://example.com", StatusCode: 200, Fingerprints: `[]`, ResponseTime: 50}

	if !betterFingerprintResult(candidate, current) {
		t.Fatalf("expected healthy status to replace unhealthy no-fingerprint result")
	}
}
