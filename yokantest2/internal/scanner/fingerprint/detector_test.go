package fingerprint

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestDetectorDetectURLMatchesBuiltInFingerprints(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "WordPress")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><meta name="generator" content="WordPress 6.4"></head><body>/wp-content/app</body></html>`))
	}))
	defer server.Close()

	detector, err := NewDetector(DetectionOptions{
		FingerprintsPath: filepath.Join(t.TempDir(), "missing-fingerprints.json"),
		Timeout:          2,
		Threads:          4,
	})
	if err != nil {
		t.Fatalf("NewDetector error: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	results, err := detector.DetectURL(ctx, server.URL)
	if err != nil {
		t.Fatalf("DetectURL error: %v", err)
	}

	if !hasFingerprint(results, "WordPress") {
		t.Fatalf("expected WordPress fingerprint, got %#v", results)
	}
}

func TestDetectorDetectURLsBatchDoesNotDeadlock(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "WordPress")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<meta name="generator" content="WordPress 6.4"><div>wp-content</div>`))
	}))
	defer server.Close()

	detector, err := NewDetector(DetectionOptions{
		FingerprintsPath: filepath.Join(t.TempDir(), "missing-fingerprints.json"),
		Timeout:          2,
		Threads:          8,
	})
	if err != nil {
		t.Fatalf("NewDetector error: %v", err)
	}

	urls := make([]string, 0, 48)
	for i := 0; i < 48; i++ {
		urls = append(urls, fmt.Sprintf("%s/?i=%d", server.URL, i))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	results, err := detector.DetectURLs(ctx, urls)
	if err != nil {
		t.Fatalf("DetectURLs error: %v", err)
	}
	if len(results) != len(urls) {
		t.Fatalf("expected %d result entries, got %d", len(urls), len(results))
	}
	for _, url := range urls {
		if !hasFingerprint(results[url], "WordPress") {
			t.Fatalf("expected WordPress fingerprint for %s, got %#v", url, results[url])
		}
	}
}

func hasFingerprint(results []Fingerprint, name string) bool {
	for _, item := range results {
		if item.Name == name {
			return true
		}
	}
	return false
}
