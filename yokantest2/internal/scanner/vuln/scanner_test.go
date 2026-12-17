package vuln

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestScannerScanTargetMatchesPOCWithoutHanging(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/debug" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Yokan-Test", "vulnerable")
		_, _ = w.Write([]byte("yokan-vulnerable-marker"))
	}))
	defer server.Close()

	scanner, err := NewScanner(ScanOptions{Concurrency: 4, Timeout: 2})
	if err != nil {
		t.Fatalf("NewScanner error: %v", err)
	}
	scanner.pocs = []POC{bodyMatcherPOC("poc-debug", "/debug", "yokan-vulnerable-marker", []string{"YokanDebug"})}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	results, err := scanner.ScanTarget(ctx, server.URL, []string{"YokanDebug"})
	if err != nil {
		t.Fatalf("ScanTarget error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected one vulnerability, got %d: %#v", len(results), results)
	}
	if results[0].RequestData["url"] != server.URL+"/debug" {
		t.Fatalf("unexpected request url: %#v", results[0].RequestData)
	}
}

func TestScannerScanTargetFiltersPOCsByFingerprint(t *testing.T) {
	var hitNacos, hitOther bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nacos":
			hitNacos = true
			_, _ = w.Write([]byte("nacos-match"))
		case "/other":
			hitOther = true
			_, _ = w.Write([]byte("other-match"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	scanner, err := NewScanner(ScanOptions{Concurrency: 2, Timeout: 2})
	if err != nil {
		t.Fatalf("NewScanner error: %v", err)
	}
	scanner.pocs = []POC{
		bodyMatcherPOC("poc-nacos", "/nacos", "nacos-match", []string{"Nacos"}),
		bodyMatcherPOC("poc-other", "/other", "other-match", []string{"OtherCMS"}),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	results, err := scanner.ScanTarget(ctx, server.URL, []string{"nacos"})
	if err != nil {
		t.Fatalf("ScanTarget error: %v", err)
	}
	if len(results) != 1 || results[0].ID != "poc-nacos" {
		t.Fatalf("expected only nacos POC result, got %#v", results)
	}
	if !hitNacos {
		t.Fatalf("expected nacos POC to execute")
	}
	if hitOther {
		t.Fatalf("fingerprint filter should prevent unrelated POC execution")
	}
}

func TestScannerScanTargetsBatchDoesNotDeadlock(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("batch-vulnerable-marker"))
	}))
	defer server.Close()

	scanner, err := NewScanner(ScanOptions{Concurrency: 8, Timeout: 2})
	if err != nil {
		t.Fatalf("NewScanner error: %v", err)
	}
	scanner.pocs = []POC{
		bodyMatcherPOC("poc-batch", "/probe", "batch-vulnerable-marker", []string{"BatchCMS"}),
	}

	targets := make(map[string][]string)
	for i := 0; i < 40; i++ {
		targets[fmt.Sprintf("%s/t%d", server.URL, i)] = []string{"BatchCMS"}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	results, err := scanner.ScanTargets(ctx, targets)
	if err != nil {
		t.Fatalf("ScanTargets error: %v", err)
	}
	if len(results) != len(targets) {
		t.Fatalf("expected %d target result entries, got %d", len(targets), len(results))
	}
}

func bodyMatcherPOC(id, path, marker string, fingerprints []string) POC {
	return POC{
		ID:           id,
		Name:         id,
		Type:         "go-test",
		Severity:     "medium",
		Fingerprints: fingerprints,
		Rules: []Rule{{
			Method: "GET",
			Path:   path,
			Matchers: []Matcher{{
				Type:      "body",
				Words:     []string{marker},
				Condition: "or",
			}},
		}},
	}
}
