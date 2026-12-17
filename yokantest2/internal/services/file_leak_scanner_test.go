package services

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"yokantest2/internal/models"
	"yokantest2/internal/utils"
)

func TestFileLeakContentSizeFilterOnlyDedupesHTML(t *testing.T) {
	scanner := &FileLeakScanner{}
	results := make([]models.FileLeakResult, 0, 75)

	// Same-length non-HTML leak candidates must not be length-deduped.
	for i := 0; i < 25; i++ {
		results = append(results, models.FileLeakResult{
			FilePath:    fmt.Sprintf("/backup-%02d.zip", i),
			FullURL:     fmt.Sprintf("https://example.test/backup-%02d.zip", i),
			StatusCode:  200,
			ContentType: "application/zip",
			ContentSize: 4096,
		})
	}

	// Same-length HTML pages are likely SPA/WAF/splash noise and should be filtered.
	for i := 0; i < 25; i++ {
		results = append(results, models.FileLeakResult{
			FilePath:    fmt.Sprintf("/page-%02d.html", i),
			FullURL:     fmt.Sprintf("https://example.test/page-%02d.html", i),
			StatusCode:  200,
			ContentType: "text/html; charset=utf-8",
			ContentSize: 8192,
		})
	}

	// Same-length non-HTML with a non-200 status must also be preserved.
	for i := 0; i < 25; i++ {
		results = append(results, models.FileLeakResult{
			FilePath:    fmt.Sprintf("/api-export-%02d.json", i),
			FullURL:     fmt.Sprintf("https://example.test/api-export-%02d.json", i),
			StatusCode:  405,
			ContentType: "application/json",
			ContentSize: 8192,
		})
	}

	filtered := scanner.filterByContentSizePattern(results)
	if got, want := len(filtered), 50; got != want {
		t.Fatalf("filtered result count = %d, want %d", got, want)
	}

	for _, result := range filtered {
		if fileLeakResultLooksHTML(result) {
			t.Fatalf("HTML result should have been filtered: %+v", result)
		}
		if !strings.HasSuffix(result.FilePath, ".zip") && !strings.HasSuffix(result.FilePath, ".json") {
			t.Fatalf("unexpected non-HTML result after filtering: %+v", result)
		}
	}
}

func TestNewFileLeakScannerWithProxyConfigUsesProvidedSnapshot(t *testing.T) {
	scanner := NewFileLeakScannerWithProxyConfig(nil, &utils.ProxyConfig{
		Configured: true,
		Enabled:    true,
		HTTPProxy:  "http://127.0.0.1:7890",
	})
	defer scanner.Close()

	if scanner.initErr != nil {
		t.Fatalf("NewFileLeakScannerWithProxyConfig initErr = %v", scanner.initErr)
	}
	if scanner.headlessProxyURL != "http://127.0.0.1:7890" {
		t.Fatalf("headless proxy URL = %q, want configured proxy", scanner.headlessProxyURL)
	}

	transport, ok := scanner.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", scanner.httpClient.Transport)
	}
	req, err := http.NewRequest(http.MethodGet, "https://example.test", nil)
	if err != nil {
		t.Fatalf("NewRequest error: %v", err)
	}
	proxyURL, err := transport.Proxy(req)
	if err != nil {
		t.Fatalf("transport.Proxy error: %v", err)
	}
	if proxyURL == nil || proxyURL.String() != "http://127.0.0.1:7890" {
		t.Fatalf("proxy URL = %#v, want configured proxy", proxyURL)
	}
}

func TestFileLeakResultLooksHTML(t *testing.T) {
	tests := []struct {
		name   string
		result models.FileLeakResult
		want   bool
	}{
		{
			name: "content type html",
			result: models.FileLeakResult{
				ContentType: "text/html; charset=utf-8",
				FilePath:    "/download",
				FullURL:     "https://example.test/download",
			},
			want: true,
		},
		{
			name: "html file path without html content type",
			result: models.FileLeakResult{
				ContentType: "application/octet-stream",
				FilePath:    "/index.htm",
				FullURL:     "https://example.test/index.htm",
			},
			want: true,
		},
		{
			name: "non html archive",
			result: models.FileLeakResult{
				ContentType: "application/zip",
				FilePath:    "/backup.zip",
				FullURL:     "https://example.test/backup.zip",
			},
			want: false,
		},
		{
			name: "archive name contains html extension fragment",
			result: models.FileLeakResult{
				ContentType: "application/zip",
				FilePath:    "/backup.html.zip",
				FullURL:     "https://example.test/backup.html.zip",
			},
			want: false,
		},
		{
			name: "non html json",
			result: models.FileLeakResult{
				ContentType: "application/json",
				FilePath:    "/api/export.json",
				FullURL:     "https://example.test/api/export.json",
			},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := fileLeakResultLooksHTML(tt.result); got != tt.want {
				t.Fatalf("fileLeakResultLooksHTML() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestVerifyFileAdvancedFiltersGenericJSONNoiseAndKeepsSensitivePreview(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/get-user-info", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":401,"message":"please login","data":null}`))
	})
	mux.HandleFunc("/config.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"db_pass":"secret","token":"abc"}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	scanner := &FileLeakScanner{
		httpClient:        server.Client(),
		customHeaders:     map[string]string{},
		globalRateLimiter: make(chan struct{}, 4),
		circuitBreakers:   map[string]*CircuitBreaker{},
		cbMu:              &sync.RWMutex{},
	}

	verified, statusCode, _, _, _, preview := scanner.verifyFileAdvanced(context.Background(), server.URL+"/api/get-user-info")
	if verified {
		t.Fatal("generic login JSON should not be verified as file leak")
	}
	if statusCode != 0 {
		t.Fatalf("generic login JSON status = %d, want 0 so caller skips saving", statusCode)
	}
	if !strings.Contains(preview, "please login") {
		t.Fatalf("preview should keep triage evidence, got %q", preview)
	}

	verified, statusCode, _, _, _, preview = scanner.verifyFileAdvanced(context.Background(), server.URL+"/config.json")
	if !verified || statusCode != 200 {
		t.Fatalf("sensitive config JSON should remain verified, verified=%v status=%d preview=%q", verified, statusCode, preview)
	}
	if !strings.Contains(preview, "db_pass") {
		t.Fatalf("sensitive preview missing db_pass: %q", preview)
	}
}

func TestPortScanItemCanProduceURLOnlyAllowsWebPorts(t *testing.T) {
	tests := []struct {
		name string
		item map[string]interface{}
		want bool
	}{
		{name: "web port", item: map[string]interface{}{"type": "port_scan_result", "value": "example.test:8080", "service": "HTTP-Alt"}, want: true},
		{name: "dns port", item: map[string]interface{}{"type": "port_scan_result", "value": "example.test:53", "service": "DNS"}, want: false},
		{name: "unknown default non web", item: map[string]interface{}{"type": "port_scan_result", "ip": "example.test", "port": 554, "service": "RTSP"}, want: false},
		{name: "web service marker", item: map[string]interface{}{"type": "port_scan_result", "ip": "example.test", "port": 12345, "service": "Jenkins"}, want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := portScanItemCanProduceURL(tt.item); got != tt.want {
				t.Fatalf("got %v want %v", got, tt.want)
			}
		})
	}
}

func TestRouteExtractorSourceMapRoutes(t *testing.T) {
	re := NewRouteExtractor(nil)
	re.targetHost = "example.test"
	payload := &sourceMapPayload{
		Sources: []string{"src/router/index.ts"},
		SourcesContent: []string{`export default [
			{ path: "/admin/console", component: AdminConsole },
			{ path: "/api/private/export", component: ExportView },
		]`},
	}

	routes := re.extractRoutesFromSourceMapPayload(payload)
	got := map[string]bool{}
	for _, route := range routes {
		got[route] = true
	}
	if !got["/admin/console"] || !got["/api/private/export"] {
		t.Fatalf("sourcemap routes = %#v", routes)
	}
}

func TestFileLeakContextErrorsAreBenignProbeFailures(t *testing.T) {
	if !isFileLeakContextError(context.Canceled) {
		t.Fatal("context.Canceled should be treated as a benign auxiliary probe error")
	}
	if !isFileLeakContextError(context.DeadlineExceeded) {
		t.Fatal("context.DeadlineExceeded should be treated as a benign auxiliary probe error")
	}
}

func TestRouteExtractorWebpackRuntimeChunkCandidates(t *testing.T) {
	re := NewRouteExtractor(nil)
	baseURL, _ := url.Parse("https://example.test/static/js/main.js")
	js := `n.u=function(e){return "js/"+({123:"admin-panel",456:"user-center"}[e]||e)+"."+{123:"abcdef12",456:"12345678"}[e]+".js"}`

	chunks := re.extractWebpackRuntimeChunkCandidates(js, baseURL)
	got := map[string]bool{}
	for _, chunk := range chunks {
		got[chunk] = true
	}
	if !got["js/admin-panel.abcdef12.js"] || !got["js/user-center.12345678.js"] {
		t.Fatalf("webpack runtime chunks = %#v", chunks)
	}
}
