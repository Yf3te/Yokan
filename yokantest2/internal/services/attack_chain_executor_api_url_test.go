package services

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"yokantest2/internal/utils"
)

func TestResolveToolExecutionAPIURL(t *testing.T) {
	t.Run("prefers internal api base url", func(t *testing.T) {
		t.Setenv("INTERNAL_API_BASE_URL", "http://yokan-backend:8692")
		t.Setenv("BACKEND_URL", "http://ignored-backend:9999")
		t.Setenv("API_HOST", "ignored-host")
		t.Setenv("PORT", "7777")

		got := resolveToolExecutionAPIURL()
		want := "http://yokan-backend:8692/api/v1/tools/execute"
		if got != want {
			t.Fatalf("expected %q, got %q", want, got)
		}
	})

	t.Run("falls back to backend url", func(t *testing.T) {
		t.Setenv("INTERNAL_API_BASE_URL", "")
		t.Setenv("BACKEND_URL", "http://yokan-backend:8692/")
		t.Setenv("API_HOST", "ignored-host")
		t.Setenv("PORT", "7777")

		got := resolveToolExecutionAPIURL()
		want := "http://yokan-backend:8692/api/v1/tools/execute"
		if got != want {
			t.Fatalf("expected %q, got %q", want, got)
		}
	})

	t.Run("falls back to api host and port", func(t *testing.T) {
		t.Setenv("INTERNAL_API_BASE_URL", "")
		t.Setenv("BACKEND_URL", "")
		t.Setenv("API_HOST", "127.0.0.1")
		t.Setenv("PORT", "8692")

		got := resolveToolExecutionAPIURL()
		want := "http://127.0.0.1:8692/api/v1/tools/execute"
		if got != want {
			t.Fatalf("expected %q, got %q", want, got)
		}
	})

	t.Run("uses localhost default fallback", func(t *testing.T) {
		t.Setenv("INTERNAL_API_BASE_URL", "")
		t.Setenv("BACKEND_URL", "")
		t.Setenv("API_HOST", "")
		t.Setenv("PORT", "")

		got := resolveToolExecutionAPIURL()
		want := "http://localhost:8080/api/v1/tools/execute"
		if got != want {
			t.Fatalf("expected %q, got %q", want, got)
		}
	})
}

func TestAttackChainToolHTTPClientReadsProxyPoolButBypassesInternalBackend(t *testing.T) {
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer proxyServer.Close()

	t.Setenv("YOKAN_PROXY_REWRITE_LOOPBACK", "0")
	t.Setenv("INTERNAL_API_BASE_URL", "http://yokan-backend:8692")
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("ALL_PROXY", "")
	t.Setenv("http_proxy", "")
	t.Setenv("https_proxy", "")
	t.Setenv("all_proxy", "")

	tmpDir := t.TempDir()
	oldCwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd error: %v", err)
	}
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatalf("Chdir temp error: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(oldCwd)
		utils.ResetProxyCache()
	})
	if err := os.MkdirAll("data", 0o755); err != nil {
		t.Fatalf("MkdirAll data error: %v", err)
	}
	config := fmt.Sprintf(`{
		"proxy_pool":{
			"enabled":true,
			"strategy":"fastest",
			"apply_to":{"target_probe":true},
			"proxies":[{"id":"test","url":%q,"enabled":true,"status":"alive","latency_ms":1,"last_egress_ip":"203.0.113.8","last_direct_ip":"198.51.100.10"}]
		}
	}`, proxyServer.URL)
	if err := os.WriteFile(filepath.Join("data", "global-config.json"), []byte(config), 0o644); err != nil {
		t.Fatalf("write proxy config error: %v", err)
	}
	utils.ResetProxyCache()

	executor := &AttackChainExecutor{
		httpClientPool: make(map[time.Duration]*http.Client),
	}
	client := executor.getHTTPClient(time.Second)
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", client.Transport)
	}
	if transport.Proxy == nil {
		t.Fatal("expected managed proxy function for target_probe policy")
	}

	internalReq, err := http.NewRequest(http.MethodPost, resolveToolExecutionAPIURL(), nil)
	if err != nil {
		t.Fatalf("NewRequest internal error: %v", err)
	}
	internalProxy, err := transport.Proxy(internalReq)
	if err != nil {
		t.Fatalf("internal transport.Proxy error: %v", err)
	}
	if internalProxy != nil {
		t.Fatalf("internal tool API client must bypass proxies, got %s", internalProxy)
	}

	externalReq, err := http.NewRequest(http.MethodGet, "http://example.com", nil)
	if err != nil {
		t.Fatalf("NewRequest external error: %v", err)
	}
	externalProxy, err := transport.Proxy(externalReq)
	if err != nil {
		t.Fatalf("external transport.Proxy error: %v", err)
	}
	if externalProxy == nil || externalProxy.String() != proxyServer.URL {
		t.Fatalf("external target should use proxy pool, got %#v", externalProxy)
	}
}
