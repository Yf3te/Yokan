package api

import (
	"compress/gzip"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExtractSwaggerSpecURLFromHTML(t *testing.T) {
	pageURL := "http://203.0.113.163:8000/index.html"
	html := `<!DOCTYPE html>
<html>
<head><title>Swagger UI</title></head>
<body>
<div id="swagger-ui"></div>
<script>
window.onload = function () {
  var configObject = JSON.parse('{"urls":[{"url":"/swagger/Group2News/swagger.json","name":"集团官网API文档V1.0"}]}');
  const ui = SwaggerUIBundle(configObject);
}
</script>
</body>
</html>`

	specURL, err := extractSwaggerSpecURLFromHTML([]byte(html), pageURL)
	if err != nil {
		t.Fatalf("extractSwaggerSpecURLFromHTML returned error: %v", err)
	}

	if specURL != "http://203.0.113.163:8000/swagger/Group2News/swagger.json" {
		t.Fatalf("unexpected spec url: %s", specURL)
	}
}

func TestFetchSwaggerDocumentSupportsSwaggerUIHTML(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/index.html", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!DOCTYPE html>
<html>
<head><title>Swagger UI</title></head>
<body>
<script>
window.onload = function () {
  var configObject = {"url":"/swagger.json"};
  SwaggerUIBundle(configObject);
}
</script>
</body>
</html>`))
	})
	mux.HandleFunc("/swagger.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"openapi":"3.0.3","paths":{"/health":{"get":{"summary":"health"}}}}`))
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	handler := &SwaggerTesterHandler{
		HTTPClient:     server.Client(),
		RequestTimeout: 5 * time.Second,
	}

	doc, version, err := handler.fetchSwaggerDocument(context.Background(), server.URL+"/index.html")
	if err != nil {
		t.Fatalf("fetchSwaggerDocument returned error: %v", err)
	}

	if version != "3.0.3" {
		t.Fatalf("unexpected swagger version: %s", version)
	}

	rawPaths, ok := doc["paths"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected paths section, got %#v", doc["paths"])
	}

	if _, exists := rawPaths["/health"]; !exists {
		t.Fatalf("expected /health path in parsed spec, got keys: %v", strings.Join(mapKeys(rawPaths), ","))
	}
}

func mapKeys(input map[string]interface{}) []string {
	keys := make([]string, 0, len(input))
	for key := range input {
		keys = append(keys, key)
	}
	return keys
}

func TestFetchSwaggerDocumentRetriesEOFAndSendsBrowserHeaders(t *testing.T) {
	attempts := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/v3/api-docs", func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if r.Header.Get("User-Agent") == "" || !strings.Contains(r.Header.Get("Accept"), "application/json") || r.Header.Get("Accept-Encoding") != "gzip" {
			t.Fatalf("missing robust import headers: UA=%q Accept=%q Encoding=%q", r.Header.Get("User-Agent"), r.Header.Get("Accept"), r.Header.Get("Accept-Encoding"))
		}
		if attempts == 1 {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatalf("test server does not support hijacking")
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Fatalf("hijack failed: %v", err)
			}
			_ = conn.Close()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"openapi":"3.0.3","paths":{"/retry":{"get":{"summary":"retry"}}}}`))
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	handler := &SwaggerTesterHandler{
		HTTPClient:     server.Client(),
		RequestTimeout: 5 * time.Second,
	}

	doc, version, err := handler.fetchSwaggerDocument(context.Background(), server.URL+"/v3/api-docs")
	if err != nil {
		t.Fatalf("fetchSwaggerDocument returned error after EOF retry: %v", err)
	}
	if attempts != 2 {
		t.Fatalf("expected one retry after EOF, got %d attempts", attempts)
	}
	if version != "3.0.3" {
		t.Fatalf("unexpected swagger version: %s", version)
	}
	if _, ok := doc["paths"].(map[string]interface{})["/retry"]; !ok {
		t.Fatalf("expected /retry path in parsed spec")
	}
}

func TestFetchSwaggerDocumentAppliesCustomHeadersOnImport(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v3/api-docs", func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Cookie"); got != "sid=abc" {
			t.Fatalf("expected import request to include custom Cookie header, got %q", got)
		}
		if got := r.Header.Get("X-Token"); got != "secret" {
			t.Fatalf("expected import request to include custom X-Token header, got %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"openapi":"3.0.3","paths":{"/custom-header":{"get":{"summary":"custom"}}}}`))
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	handler := &SwaggerTesterHandler{
		HTTPClient:     server.Client(),
		RequestTimeout: 5 * time.Second,
	}

	doc, _, err := handler.fetchSwaggerDocument(context.Background(), server.URL+"/v3/api-docs", "Cookie: sid=abc\nX-Token: secret")
	if err != nil {
		t.Fatalf("fetchSwaggerDocument returned error with custom headers: %v", err)
	}
	if _, ok := doc["paths"].(map[string]interface{})["/custom-header"]; !ok {
		t.Fatalf("expected /custom-header path in parsed spec")
	}
}

func TestFetchSwaggerDocumentReadsGzipBody(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v3/api-docs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		defer gz.Close()
		_, _ = gz.Write([]byte(`{"openapi":"3.1.0","paths":{"/gzip":{"get":{"summary":"gzip"}}}}`))
	})

	server := httptest.NewServer(mux)
	defer server.Close()

	handler := &SwaggerTesterHandler{
		HTTPClient:     server.Client(),
		RequestTimeout: 5 * time.Second,
	}

	doc, version, err := handler.fetchSwaggerDocument(context.Background(), server.URL+"/v3/api-docs")
	if err != nil {
		t.Fatalf("fetchSwaggerDocument returned error for gzip response: %v", err)
	}
	if version != "3.1.0" {
		t.Fatalf("unexpected swagger version: %s", version)
	}
	if _, ok := doc["paths"].(map[string]interface{})["/gzip"]; !ok {
		t.Fatalf("expected /gzip path in parsed spec")
	}
}

func TestFetchSwaggerDocumentFallsBackToHTTPAfterHTTPSEOF(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v3/api-docs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"openapi":"3.0.3","paths":{"/fallback":{"get":{"summary":"fallback"}}}}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	handler := &SwaggerTesterHandler{
		HTTPClient:     server.Client(),
		RequestTimeout: 5 * time.Second,
	}

	httpURL := server.URL + "/v3/api-docs"
	httpsURL := "https://" + strings.TrimPrefix(httpURL, "http://")
	doc, version, err := handler.fetchSwaggerDocument(context.Background(), httpsURL)
	if err != nil {
		t.Fatalf("expected HTTP fallback after HTTPS EOF/TLS close, got error: %v", err)
	}
	if version != "3.0.3" {
		t.Fatalf("unexpected swagger version: %s", version)
	}
	if _, ok := doc["paths"].(map[string]interface{})["/fallback"]; !ok {
		t.Fatalf("expected /fallback path in parsed spec")
	}
}

func TestSwaggerImportURLCandidatesAddsHTTPForHTTPS(t *testing.T) {
	port := freeTestTCPPort(t)
	candidates := swaggerImportURLCandidates(fmt.Sprintf("https://127.0.0.1:%d/yethan/v3/api-docs", port))
	if len(candidates) != 2 {
		t.Fatalf("expected https and http candidates, got %v", candidates)
	}
	if !strings.HasPrefix(candidates[0], "https://") || !strings.HasPrefix(candidates[1], "http://") {
		t.Fatalf("unexpected candidate schemes: %v", candidates)
	}
}

func freeTestTCPPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free tcp port: %v", err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}
