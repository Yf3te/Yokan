package utils

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeProxyConfigForTest(t *testing.T, content string) {
	t.Helper()
	t.Setenv("YOKAN_PROXY_REWRITE_LOOPBACK", "0")

	dir := t.TempDir()
	configFilePath = filepath.Join(dir, "global-config.json")
	if err := os.WriteFile(configFilePath, []byte(content), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	ResetProxyCache()
}

func newTestHTTPProxy(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL == nil || !r.URL.IsAbs() {
			http.Error(w, "expected absolute proxy request URL", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "proxied")
	}))
}

func newEgressHTTPProxy(t *testing.T, egressIP string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL == nil || !r.URL.IsAbs() {
			http.Error(w, "expected absolute proxy request URL", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, egressIP+"\n")
	}))
}

func withProxyEgressCheckURLsForTest(t *testing.T, urls []string) {
	t.Helper()
	oldURLs := proxyEgressCheckURLs
	oldIP := directEgressIP
	oldSignature := directEgressSignature
	oldCheckedAt := directEgressCheckedAt
	oldErr := directEgressErr
	proxyEgressCheckURLs = urls
	directEgressIP = ""
	directEgressSignature = ""
	directEgressCheckedAt = time.Time{}
	directEgressErr = ""
	t.Cleanup(func() {
		proxyEgressCheckURLs = oldURLs
		directEgressIP = oldIP
		directEgressSignature = oldSignature
		directEgressCheckedAt = oldCheckedAt
		directEgressErr = oldErr
	})
}

func verifiedPoolProxy(rawURL string) ProxyPoolProxy {
	return ProxyPoolProxy{
		URL:          rawURL,
		Enabled:      true,
		Status:       "alive",
		LastEgressIP: "203.0.113.8",
		LastDirectIP: "198.51.100.10",
	}
}

func preserveHTTPDefaultsForTest(t *testing.T) {
	t.Helper()
	oldTransport := http.DefaultTransport
	oldClient := http.DefaultClient
	oldDefaultInstalled := defaultInstalled
	t.Cleanup(func() {
		defaultHTTPMu.Lock()
		defaultInstalled = false
		defaultHTTPMu.Unlock()
		ResetProxyCache()
		http.DefaultTransport = oldTransport
		http.DefaultClient = oldClient
		defaultHTTPMu.Lock()
		defaultInstalled = oldDefaultInstalled
		defaultHTTPMu.Unlock()
	})
}

func proxyURLHost(proxyURL string) string {
	trimmed := strings.TrimPrefix(proxyURL, "http://")
	trimmed = strings.TrimPrefix(trimmed, "https://")
	return trimmed
}

func TestCreateManagedHTTPTransportUsesConfiguredProxy(t *testing.T) {
	oldConfigPath := configFilePath
	defer func() {
		configFilePath = oldConfigPath
		ResetProxyCache()
	}()

	writeProxyConfigForTest(t, `{"proxy":{"enabled":true,"http_proxy":"http://127.0.0.1:7890","https_proxy":""}}`)

	transport, err := CreateManagedHTTPTransport(nil, ManagedTransportOptions{
		TrafficClass: ProxyClassThirdPartyAPI,
	})
	if err != nil {
		t.Fatalf("CreateManagedHTTPTransport error: %v", err)
	}

	req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatalf("NewRequest error: %v", err)
	}

	proxyURL, err := transport.Proxy(req)
	if err != nil {
		t.Fatalf("transport.Proxy error: %v", err)
	}
	if proxyURL == nil || proxyURL.String() != "http://127.0.0.1:7890" {
		t.Fatalf("unexpected proxy URL: %#v", proxyURL)
	}
}

func TestCreateManagedHTTPTransportUsesGatewayWhenEnabled(t *testing.T) {
	oldConfigPath := configFilePath
	defer func() {
		configFilePath = oldConfigPath
		ResetProxyCache()
	}()

	t.Setenv("YOKAN_PROXY_GATEWAY_ENV_ENABLED", "true")
	t.Setenv("YOKAN_PROXY_GATEWAY_HTTP_URL", "http://127.0.0.1:18080")
	writeProxyConfigForTest(t, `{
		"proxy_pool":{
			"enabled":true,
			"strategy":"round_robin",
			"apply_to":{"target_probe":true},
			"proxies":[{
				"id":"px-upstream",
				"url":"http://198.51.100.10:8888",
				"enabled":true,
				"status":"alive",
				"last_egress_ip":"203.0.113.10",
				"last_direct_ip":"198.51.100.20"
			}]
		}
	}`)

	transport, err := CreateManagedHTTPTransport(nil, ManagedTransportOptions{
		TrafficClass: ProxyClassTargetProbe,
	})
	if err != nil {
		t.Fatalf("CreateManagedHTTPTransport error: %v", err)
	}

	req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatalf("NewRequest error: %v", err)
	}
	proxyURL, err := transport.Proxy(req)
	if err != nil {
		t.Fatalf("transport.Proxy error: %v", err)
	}
	if proxyURL == nil || proxyURL.String() != "http://127.0.0.1:18080" {
		t.Fatalf("proxy URL = %#v, want local gateway", proxyURL)
	}
	if got := transport.ProxyConnectHeader.Get(ManagedProxyTrafficClassHeader); got != string(ProxyClassTargetProbe) {
		t.Fatalf("gateway traffic class header = %q, want %q", got, ProxyClassTargetProbe)
	}
}

func TestNormalizeProxyURLRewritesLoopbackForContainerProxy(t *testing.T) {
	t.Setenv("YOKAN_PROXY_REWRITE_LOOPBACK", "1")
	t.Setenv("YOKAN_PROXY_CONTAINER_HOST", "host.docker.internal")

	got, err := normalizeProxyURL("http://127.0.0.1:8080")
	if err != nil {
		t.Fatalf("normalizeProxyURL error: %v", err)
	}
	if got != "http://host.docker.internal:8080" {
		t.Fatalf("normalized proxy = %q, want Docker host rewrite", got)
	}
}

func TestManagedProxyGatewayURLsDoNotRewriteLoopbackForContainer(t *testing.T) {
	t.Setenv("YOKAN_PROXY_REWRITE_LOOPBACK", "1")
	t.Setenv("YOKAN_PROXY_CONTAINER_HOST", "host.docker.internal")
	t.Setenv("YOKAN_PROXY_GATEWAY_ENV_ENABLED", "true")
	t.Setenv("YOKAN_PROXY_GATEWAY_SOCKS_URL", "socks5h://127.0.0.1:10808")
	t.Setenv("YOKAN_PROXY_GATEWAY_HTTP_URL", "http://127.0.0.1:18080")

	socksURL, ok := ManagedProxyGatewaySocksURL()
	if !ok || socksURL != "socks5h://127.0.0.1:10808" {
		t.Fatalf("socks gateway URL = %q ok=%v, want loopback unchanged", socksURL, ok)
	}
	if httpURL := ManagedProxyGatewayHTTPURL(); httpURL != "http://127.0.0.1:18080" {
		t.Fatalf("http gateway URL = %q, want loopback unchanged", httpURL)
	}
}

func TestResolveManagedBrowserProxyServerUsesGatewayLoopbackUnchanged(t *testing.T) {
	t.Setenv("YOKAN_PROXY_REWRITE_LOOPBACK", "1")
	t.Setenv("YOKAN_PROXY_CONTAINER_HOST", "host.docker.internal")
	t.Setenv("YOKAN_PROXY_GATEWAY_ENV_ENABLED", "true")
	t.Setenv("YOKAN_PROXY_GATEWAY_SOCKS_URL", "socks5h://127.0.0.1:10808")

	cfg := &ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				string(ProxyClassSiteScreenshot): true,
			},
			Proxies: []ProxyPoolProxy{
				verifiedPoolProxy("http://198.51.100.10:8888"),
			},
		},
	}
	server, decision, err := ResolveManagedBrowserProxyServer(cfg, ProxyClassSiteScreenshot)
	if err != nil {
		t.Fatalf("ResolveManagedBrowserProxyServer error: %v", err)
	}
	if decision.ProxyURL != "socks5h://127.0.0.1:10808" {
		t.Fatalf("decision proxy = %q, want loopback gateway unchanged", decision.ProxyURL)
	}
	if server != "socks5://127.0.0.1:10808" {
		t.Fatalf("browser server = %q, want loopback gateway unchanged", server)
	}
}

func TestCreateHTTPTransportUsesConfiguredHTTPSProxyFallback(t *testing.T) {
	oldConfigPath := configFilePath
	defer func() {
		configFilePath = oldConfigPath
		ResetProxyCache()
	}()

	writeProxyConfigForTest(t, `{"proxy":{"enabled":true,"http_proxy":"","https_proxy":"http://127.0.0.1:7891"}}`)

	transport := CreateHTTPTransport()
	req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatalf("NewRequest error: %v", err)
	}

	proxyURL, err := transport.Proxy(req)
	if err != nil {
		t.Fatalf("transport.Proxy error: %v", err)
	}
	if proxyURL == nil || proxyURL.String() != "http://127.0.0.1:7891" {
		t.Fatalf("unexpected proxy URL: %#v", proxyURL)
	}
}

func TestCreateManagedHTTPTransportRejectsConflictingConfiguredProxies(t *testing.T) {
	oldConfigPath := configFilePath
	defer func() {
		configFilePath = oldConfigPath
		ResetProxyCache()
	}()

	writeProxyConfigForTest(t, `{"proxy":{"enabled":true,"http_proxy":"http://127.0.0.1:7890","https_proxy":"http://127.0.0.1:7891"}}`)

	_, err := CreateManagedHTTPTransport(nil, ManagedTransportOptions{
		TrafficClass: ProxyClassThirdPartyAPI,
	})
	if err == nil {
		t.Fatal("expected conflict error, got nil")
	}
}

func TestCreateManagedHTTPTransportFallsBackToEnvForWhitelistedModule(t *testing.T) {
	oldConfigPath := configFilePath
	defer func() {
		configFilePath = oldConfigPath
		ResetProxyCache()
	}()

	configFilePath = filepath.Join(t.TempDir(), "missing-global-config.json")
	ResetProxyCache()
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:8080")

	transport, err := CreateManagedHTTPTransport(nil, ManagedTransportOptions{
		TrafficClass:     ProxyClassThirdPartyAPI,
		AllowEnvFallback: true,
	})
	if err != nil {
		t.Fatalf("CreateManagedHTTPTransport error: %v", err)
	}

	req, err := http.NewRequest(http.MethodGet, "http://example.com", nil)
	if err != nil {
		t.Fatalf("NewRequest error: %v", err)
	}

	proxyURL, err := transport.Proxy(req)
	if err != nil {
		t.Fatalf("transport.Proxy error: %v", err)
	}
	if proxyURL == nil || proxyURL.String() != "http://127.0.0.1:8080" {
		t.Fatalf("unexpected env proxy URL: %#v", proxyURL)
	}
}

func TestResolveManagedProxyDecisionBypassesProbeSensitiveTraffic(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:8080")

	decision, err := ResolveManagedProxyDecision(&ProxyConfig{
		Configured: true,
		Enabled:    true,
		HTTPProxy:  "http://127.0.0.1:7890",
	}, ProxyClassProbeSensitive, true)
	if err != nil {
		t.Fatalf("ResolveManagedProxyDecision error: %v", err)
	}
	if decision.Source != ProxySourceNone || decision.UseProxy {
		t.Fatalf("probe sensitive traffic should bypass proxy: %#v", decision)
	}
}

func TestResolveManagedProxyDecisionBypassesInternalLoopbackTraffic(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:8080")

	decision, err := ResolveManagedProxyDecision(&ProxyConfig{
		Configured: true,
		Enabled:    true,
		HTTPProxy:  "http://127.0.0.1:7890",
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				"target_probe": true,
			},
			Proxies: []ProxyPoolProxy{
				verifiedPoolProxy("socks5://127.0.0.1:1080"),
			},
		},
	}, ProxyClassInternalLoopback, true)
	if err != nil {
		t.Fatalf("ResolveManagedProxyDecision error: %v", err)
	}
	if decision.Source != ProxySourceNone || decision.UseProxy {
		t.Fatalf("internal loopback traffic should bypass all proxies: %#v", decision)
	}
}

func TestApplyProxyDecisionPreservesTransportProfile(t *testing.T) {
	base := &http.Transport{
		MaxIdleConns:        33,
		MaxIdleConnsPerHost: 7,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
	}

	transport, err := applyProxyDecisionToTransport(base, ProxyDecision{
		TrafficClass: ProxyClassTargetProbe,
		Source:       ProxySourceGlobalConfig,
		ProxyURL:     "http://127.0.0.1:7890",
		UseProxy:     true,
	})
	if err != nil {
		t.Fatalf("applyProxyDecisionToTransport error: %v", err)
	}

	if transport.MaxIdleConns != 33 || transport.MaxIdleConnsPerHost != 7 {
		t.Fatalf("transport profile was not preserved: %#v", transport)
	}
	if transport.TLSClientConfig == nil || !transport.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("TLS profile was not preserved: %#v", transport.TLSClientConfig)
	}

	req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatalf("NewRequest error: %v", err)
	}
	proxyURL, err := transport.Proxy(req)
	if err != nil {
		t.Fatalf("transport.Proxy error: %v", err)
	}
	if proxyURL == nil || proxyURL.String() != "http://127.0.0.1:7890" {
		t.Fatalf("unexpected proxy URL: %#v", proxyURL)
	}
}

func TestApplyProxyDecisionCreatesSocksDialer(t *testing.T) {
	transport, err := applyProxyDecisionToTransport(nil, ProxyDecision{
		TrafficClass: ProxyClassThirdPartyAPI,
		Source:       ProxySourceGlobalConfig,
		ProxyURL:     "socks5://127.0.0.1:1080",
		UseProxy:     true,
	})
	if err != nil {
		t.Fatalf("applyProxyDecisionToTransport error: %v", err)
	}
	if transport.DialContext == nil {
		t.Fatal("expected socks DialContext to be configured")
	}
	if transport.Proxy != nil {
		t.Fatal("expected Proxy to be nil for socks transport")
	}
}

func TestProxyDetailedRequiresChangedEgressIP(t *testing.T) {
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "198.51.100.10\n")
	}))
	defer direct.Close()
	withProxyEgressCheckURLsForTest(t, []string{direct.URL})
	proxyServer := newEgressHTTPProxy(t, "203.0.113.8")
	defer proxyServer.Close()

	result := TestProxyDetailed(proxyServer.URL, direct.URL, time.Second)
	if !result.Success {
		t.Fatalf("expected proxy with changed egress IP to pass, got: %#v", result)
	}
	if !result.EgressVerified || !result.EgressChanged {
		t.Fatalf("expected egress verification flags, got: %#v", result)
	}
	if result.DirectIP != "198.51.100.10" || result.ObservedIP != "203.0.113.8" {
		t.Fatalf("unexpected egress IPs: %#v", result)
	}
}

func TestProxyDetailedRejectsSameEgressIP(t *testing.T) {
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "198.51.100.10\n")
	}))
	defer direct.Close()
	withProxyEgressCheckURLsForTest(t, []string{direct.URL})
	proxyServer := newEgressHTTPProxy(t, "198.51.100.10")
	defer proxyServer.Close()

	result := TestProxyDetailed(proxyServer.URL, direct.URL, time.Second)
	if result.Success {
		t.Fatalf("same egress IP must not be marked alive: %#v", result)
	}
	if result.ObservedIP != "198.51.100.10" || result.DirectIP != "198.51.100.10" {
		t.Fatalf("unexpected egress IPs: %#v", result)
	}
	if !strings.Contains(result.Error, "代理出口未生效") {
		t.Fatalf("expected explicit same-egress error, got %q", result.Error)
	}
}

func TestCreateManagedHTTPTransportUsesProxyPoolAliveProxy(t *testing.T) {
	oldConfigPath := configFilePath
	defer func() {
		configFilePath = oldConfigPath
		ResetProxyCache()
	}()
	proxyServer := newTestHTTPProxy(t)
	defer proxyServer.Close()

	writeProxyConfigForTest(t, fmt.Sprintf(`{
		"proxy_pool":{
			"enabled":true,
			"strategy":"fastest",
			"rotation_interval_seconds":60,
			"healthcheck_url":"http://proxy-health.local/ping",
			"apply_to":{"third_party_api":true},
			"proxies":[
				{"id":"dead","url":"http://127.0.0.1:7001","enabled":true,"status":"dead","latency_ms":1},
				{"id":"slow","url":"http://127.0.0.1:7002","enabled":true,"status":"alive","latency_ms":300,"last_egress_ip":"203.0.113.9","last_direct_ip":"198.51.100.10"},
				{"id":"fast","url":%q,"enabled":true,"status":"alive","latency_ms":20,"last_egress_ip":"203.0.113.8","last_direct_ip":"198.51.100.10"}
			]
		}
	}`, proxyServer.URL))

	transport, err := CreateManagedHTTPTransport(nil, ManagedTransportOptions{
		TrafficClass: ProxyClassThirdPartyAPI,
	})
	if err != nil {
		t.Fatalf("CreateManagedHTTPTransport error: %v", err)
	}

	req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatalf("NewRequest error: %v", err)
	}
	proxyURL, err := transport.Proxy(req)
	if err != nil {
		t.Fatalf("transport.Proxy error: %v", err)
	}
	if proxyURL == nil || proxyURL.String() != proxyServer.URL {
		t.Fatalf("unexpected proxy pool URL: %#v", proxyURL)
	}
}

func TestProxyPoolApplyToCanDisableTrafficClass(t *testing.T) {
	decision, err := ResolveManagedProxyDecision(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				"third_party_api": false,
			},
			Proxies: []ProxyPoolProxy{
				verifiedPoolProxy("http://127.0.0.1:7003"),
			},
		},
	}, ProxyClassThirdPartyAPI, false)
	if err != nil {
		t.Fatalf("ResolveManagedProxyDecision error: %v", err)
	}
	if decision.UseProxy || decision.Source != ProxySourceNone {
		t.Fatalf("proxy pool should not apply to disabled traffic class: %#v", decision)
	}
}

func TestProxyPoolSkipsLegacyAliveProxyWithoutEgressEvidence(t *testing.T) {
	_, err := ResolveManagedProxyDecision(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				"fingerprint": true,
			},
			Proxies: []ProxyPoolProxy{
				{URL: "http://127.0.0.1:7003", Enabled: true, Status: "alive"},
				{URL: "http://127.0.0.1:7004", Enabled: true, Status: "alive", LastEgressIP: "198.51.100.10", LastDirectIP: "198.51.100.10"},
			},
		},
	}, ProxyClassFingerprint, false)
	if err == nil {
		t.Fatal("legacy alive proxies without verified changed egress must not be selected")
	}
	if !strings.Contains(err.Error(), "代理池无可用代理") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestProxyPoolSpecificApplyToOverridesBroadTrafficClass(t *testing.T) {
	proxyURL := "http://127.0.0.1:7003"
	decision, err := ResolveManagedProxyDecision(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				"target_probe": false,
				"fingerprint":  true,
			},
			Proxies: []ProxyPoolProxy{
				verifiedPoolProxy(proxyURL),
			},
		},
	}, ProxyClassFingerprint, false)
	if err != nil {
		t.Fatalf("ResolveManagedProxyDecision fingerprint error: %v", err)
	}
	if !decision.UseProxy || decision.ProxyURL != proxyURL {
		t.Fatalf("fingerprint-specific switch should override disabled target_probe bucket: %#v", decision)
	}

	decision, err = ResolveManagedProxyDecision(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				"third_party_api": false,
				"icp":             true,
			},
			Proxies: []ProxyPoolProxy{
				verifiedPoolProxy(proxyURL),
			},
		},
	}, ProxyClassICP, false)
	if err != nil {
		t.Fatalf("ResolveManagedProxyDecision icp error: %v", err)
	}
	if !decision.UseProxy || decision.ProxyURL != proxyURL {
		t.Fatalf("icp-specific switch should override disabled third_party_api bucket: %#v", decision)
	}

	decision, err = ResolveManagedProxyDecision(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				"target_probe": false,
				"file_leak":    true,
			},
			Proxies: []ProxyPoolProxy{
				verifiedPoolProxy(proxyURL),
			},
		},
	}, ProxyClassFileLeak, false)
	if err != nil {
		t.Fatalf("ResolveManagedProxyDecision file leak error: %v", err)
	}
	if !decision.UseProxy || decision.ProxyURL != proxyURL {
		t.Fatalf("file_leak-specific switch should override disabled target_probe bucket: %#v", decision)
	}

	decision, err = ResolveManagedProxyDecision(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				"third_party_api": false,
				"target_probe":    false,
				"subdomain":       true,
			},
			Proxies: []ProxyPoolProxy{
				verifiedPoolProxy(proxyURL),
			},
		},
	}, ProxyClassSubdomain, false)
	if err != nil {
		t.Fatalf("ResolveManagedProxyDecision subdomain error: %v", err)
	}
	if !decision.UseProxy || decision.ProxyURL != proxyURL {
		t.Fatalf("subdomain-specific switch should override disabled broad buckets: %#v", decision)
	}

	decision, err = ResolveManagedProxyDecision(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				"target_probe":    true,
				"site_screenshot": false,
			},
			Proxies: []ProxyPoolProxy{
				verifiedPoolProxy(proxyURL),
			},
		},
	}, ProxyClassSiteScreenshot, false)
	if err != nil {
		t.Fatalf("ResolveManagedProxyDecision site_screenshot exact false error: %v", err)
	}
	if decision.UseProxy {
		t.Fatalf("site_screenshot exact switch should override enabled target_probe bucket: %#v", decision)
	}
}

func TestProxyPoolSpecificTrafficFallsBackToBroadCompatibilityBucket(t *testing.T) {
	proxyURL := "http://127.0.0.1:7004"
	decision, err := ResolveManagedProxyDecision(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				"target_probe": true,
			},
			Proxies: []ProxyPoolProxy{
				verifiedPoolProxy(proxyURL),
			},
		},
	}, ProxyClassFingerprint, false)
	if err != nil {
		t.Fatalf("ResolveManagedProxyDecision fingerprint fallback error: %v", err)
	}
	if !decision.UseProxy || decision.ProxyURL != proxyURL {
		t.Fatalf("fingerprint traffic should preserve target_probe compatibility: %#v", decision)
	}

	decision, err = ResolveManagedProxyDecision(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				"third_party_api": true,
			},
			Proxies: []ProxyPoolProxy{
				verifiedPoolProxy(proxyURL),
			},
		},
	}, ProxyClassICP, false)
	if err != nil {
		t.Fatalf("ResolveManagedProxyDecision icp fallback error: %v", err)
	}
	if !decision.UseProxy || decision.ProxyURL != proxyURL {
		t.Fatalf("icp traffic should preserve third_party_api compatibility: %#v", decision)
	}

	decision, err = ResolveManagedProxyDecision(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				"target_probe": true,
			},
			Proxies: []ProxyPoolProxy{
				verifiedPoolProxy(proxyURL),
			},
		},
	}, ProxyClassFileLeak, false)
	if err != nil {
		t.Fatalf("ResolveManagedProxyDecision file leak fallback error: %v", err)
	}
	if !decision.UseProxy || decision.ProxyURL != proxyURL {
		t.Fatalf("file_leak traffic should preserve target_probe compatibility: %#v", decision)
	}

	decision, err = ResolveManagedProxyDecision(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				"target_probe": true,
			},
			Proxies: []ProxyPoolProxy{
				verifiedPoolProxy(proxyURL),
			},
		},
	}, ProxyClassSubdomain, false)
	if err != nil {
		t.Fatalf("ResolveManagedProxyDecision subdomain target fallback error: %v", err)
	}
	if !decision.UseProxy || decision.ProxyURL != proxyURL {
		t.Fatalf("subdomain traffic should preserve target_probe compatibility: %#v", decision)
	}

	decision, err = ResolveManagedProxyDecision(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				"target_probe": true,
			},
			Proxies: []ProxyPoolProxy{
				verifiedPoolProxy(proxyURL),
			},
		},
	}, ProxyClassSiteScreenshot, false)
	if err != nil {
		t.Fatalf("ResolveManagedProxyDecision screenshot fallback error: %v", err)
	}
	if !decision.UseProxy || decision.ProxyURL != proxyURL {
		t.Fatalf("site screenshot traffic should preserve target_probe compatibility: %#v", decision)
	}
}

func TestNormalizeProxyPoolConfigBackfillsApplyToModules(t *testing.T) {
	cfg := NormalizeProxyPoolConfig(&ProxyPoolConfig{
		ApplyTo: map[string]bool{
			"target_probe": false,
			"fingerprint":  true,
		},
	})
	if cfg.ApplyTo[string(ProxyClassTargetProbe)] {
		t.Fatal("normalize must preserve explicit target_probe=false")
	}
	if !cfg.ApplyTo[string(ProxyClassFingerprint)] {
		t.Fatal("normalize must preserve explicit fingerprint=true")
	}
	if !cfg.ApplyTo[string(ProxyClassSiteScreenshot)] {
		t.Fatal("normalize should expose site_screenshot as an explicit proxy-pool module")
	}
	if !cfg.ApplyTo[string(ProxyClassThirdPartyAPI)] || !cfg.ApplyTo[string(ProxyClassICP)] {
		t.Fatalf("normalize should backfill default module switches: %#v", cfg.ApplyTo)
	}
}

func TestResolveManagedBrowserProxyServerUsesProxyPool(t *testing.T) {
	t.Setenv("YOKAN_PROXY_REWRITE_LOOPBACK", "0")
	proxyURL := "socks5h://127.0.0.1:7006"
	server, decision, err := ResolveManagedBrowserProxyServer(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				"target_probe": true,
			},
			Proxies: []ProxyPoolProxy{
				verifiedPoolProxy(proxyURL),
			},
		},
	}, ProxyClassSiteScreenshot)
	if err != nil {
		t.Fatalf("ResolveManagedBrowserProxyServer error: %v", err)
	}
	if !decision.UseProxy || decision.ProxyURL != proxyURL {
		t.Fatalf("unexpected proxy decision: %#v", decision)
	}
	if server != "socks5://127.0.0.1:7006" {
		t.Fatalf("browser proxy server = %q, want socks5://127.0.0.1:7006", server)
	}
}

func TestResolveManagedBrowserProxyServerFailsClosedOnAuthenticatedProxy(t *testing.T) {
	t.Setenv("YOKAN_PROXY_REWRITE_LOOPBACK", "0")
	_, _, err := ResolveManagedBrowserProxyServer(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				"target_probe": true,
			},
			Proxies: []ProxyPoolProxy{
				verifiedPoolProxy("http://user:pass@127.0.0.1:7007"),
			},
		},
	}, ProxyClassSiteScreenshot)
	if err == nil {
		t.Fatal("authenticated browser proxy must fail closed instead of launching Chrome direct")
	}
	if !strings.Contains(err.Error(), "暂不支持带认证信息") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestProxyPoolEnabledWithoutConfiguredProxyReturnsError(t *testing.T) {
	_, err := ResolveManagedProxyDecision(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				"target_probe": true,
			},
			Proxies: []ProxyPoolProxy{
				{URL: "http://127.0.0.1:7003", Enabled: false, Status: "alive"},
				{URL: "http://127.0.0.1:7004", Enabled: true, Status: "dead"},
			},
		},
		Enabled:   true,
		HTTPProxy: "http://127.0.0.1:7005",
	}, ProxyClassTargetProbe, false)
	if err == nil {
		t.Fatal("enabled proxy pool without usable configured proxies must return an error, not fall back to direct")
	}
	if !strings.Contains(err.Error(), "代理池无可用代理") {
		t.Fatalf("unexpected proxy pool error: %v", err)
	}
}

func TestCreateHTTPTransportDoesNotSilentlyBypassInvalidProxyPool(t *testing.T) {
	oldConfigPath := configFilePath
	defer func() {
		configFilePath = oldConfigPath
		ResetProxyCache()
	}()

	writeProxyConfigForTest(t, `{"proxy_pool":{"enabled":true,"apply_to":{"third_party_api":true},"proxies":[]}}`)
	transport := CreateHTTPTransport()
	if transport.Proxy == nil {
		t.Fatal("invalid proxy pool must install a failing proxy function instead of silently going direct")
	}
	req, err := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if err != nil {
		t.Fatalf("NewRequest error: %v", err)
	}
	proxyURL, err := transport.Proxy(req)
	if err == nil {
		t.Fatalf("expected proxy configuration error, got proxy=%v", proxyURL)
	}
	if !strings.Contains(err.Error(), "代理池无可用代理") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCreateManagedHTTPTransportMarksBaseTransportFailingOnInvalidProxyPool(t *testing.T) {
	oldConfigPath := configFilePath
	defer func() {
		configFilePath = oldConfigPath
		ResetProxyCache()
	}()

	writeProxyConfigForTest(t, `{"proxy_pool":{"enabled":true,"apply_to":{"target_probe":true},"proxies":[]}}`)
	base := &http.Transport{}
	_, err := CreateManagedHTTPTransport(base, ManagedTransportOptions{TrafficClass: ProxyClassTargetProbe})
	if err == nil {
		t.Fatal("expected invalid proxy pool error")
	}
	if base.Proxy == nil {
		t.Fatal("base transport must be marked failing so legacy callers cannot silently go direct")
	}
	req, reqErr := http.NewRequest(http.MethodGet, "https://example.com", nil)
	if reqErr != nil {
		t.Fatalf("NewRequest error: %v", reqErr)
	}
	_, proxyErr := base.Proxy(req)
	if proxyErr == nil || !strings.Contains(proxyErr.Error(), "代理池无可用代理") {
		t.Fatalf("expected proxy pool error from base transport, got %v", proxyErr)
	}
}

func TestInstallManagedHTTPDefaultsMakesNilTransportClientsUseProxyPool(t *testing.T) {
	preserveHTTPDefaultsForTest(t)
	oldConfigPath := configFilePath
	defer func() {
		configFilePath = oldConfigPath
		ResetProxyCache()
	}()
	proxyServer := newTestHTTPProxy(t)
	defer proxyServer.Close()

	writeProxyConfigForTest(t, fmt.Sprintf(`{
		"proxy_pool":{
			"enabled":true,
			"apply_to":{"third_party_api":true},
			"proxies":[{"id":"default","url":%q,"enabled":true,"status":"alive","last_egress_ip":"203.0.113.8","last_direct_ip":"198.51.100.10"}]
		}
	}`, proxyServer.URL))

	InstallManagedHTTPDefaults()
	client := &http.Client{Timeout: time.Second}
	resp, err := client.Get("http://example.com/default-transport")
	if err != nil {
		t.Fatalf("nil-transport client should use managed default proxy: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "proxied" {
		t.Fatalf("expected response from test proxy, got %q", string(body))
	}
}

func TestInstallManagedHTTPDefaultsDoesNotDirectBypassInvalidProxyPool(t *testing.T) {
	preserveHTTPDefaultsForTest(t)
	oldConfigPath := configFilePath
	defer func() {
		configFilePath = oldConfigPath
		ResetProxyCache()
	}()

	writeProxyConfigForTest(t, `{"proxy_pool":{"enabled":true,"apply_to":{"third_party_api":true},"proxies":[]}}`)
	InstallManagedHTTPDefaults()
	client := &http.Client{Timeout: time.Second}
	_, err := client.Get("http://example.com/should-not-direct")
	if err == nil {
		t.Fatal("nil-transport client must fail when global proxy pool is enabled but has no usable proxies")
	}
	if !strings.Contains(err.Error(), "代理池无可用代理") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestManagedProxyBypassesInternalHostsButUsesProxyForExternalTargets(t *testing.T) {
	proxyServer := newTestHTTPProxy(t)
	defer proxyServer.Close()

	transport, err := applyProxyDecisionToTransport(nil, ProxyDecision{
		TrafficClass: ProxyClassTargetProbe,
		Source:       ProxySourceGlobalConfig,
		ProxyURL:     proxyServer.URL,
		UseProxy:     true,
	})
	if err != nil {
		t.Fatalf("applyProxyDecisionToTransport error: %v", err)
	}
	if transport.Proxy == nil {
		t.Fatal("expected HTTP proxy function")
	}

	internalReq, err := http.NewRequest(http.MethodPost, "http://yokan-backend:8692/api/v1/tools/execute", nil)
	if err != nil {
		t.Fatalf("NewRequest internal error: %v", err)
	}
	internalProxy, err := transport.Proxy(internalReq)
	if err != nil {
		t.Fatalf("internal transport.Proxy error: %v", err)
	}
	if internalProxy != nil {
		t.Fatalf("internal control-plane request should bypass proxy, got %s", internalProxy)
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
		t.Fatalf("external target should use proxy pool proxy, got %#v", externalProxy)
	}
}

func TestProxyIDFromURLIsStable(t *testing.T) {
	first := proxyIDFromURL("http://127.0.0.1:8080")
	second := proxyIDFromURL("http://127.0.0.1:8080")
	if first == "" || first != second {
		t.Fatalf("proxyIDFromURL should be stable, got %q and %q", first, second)
	}
}

func TestEnsureRawDirectDialAllowedBlocksWhenManagedProxyIsSelected(t *testing.T) {
	err := EnsureRawDirectDialAllowed(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				string(ProxyClassTargetProbe): true,
			},
			Proxies: []ProxyPoolProxy{{
				URL:          "http://127.0.0.1:18080",
				Enabled:      true,
				Status:       "alive",
				LastEgressIP: "203.0.113.8",
				LastDirectIP: "198.51.100.10",
			}},
		},
	}, ProxyClassTargetProbe, "端口扫描")
	if err == nil || !strings.Contains(err.Error(), "已阻止直连") {
		t.Fatalf("expected raw traffic to be blocked, got %v", err)
	}
}

func TestEnsureRawDirectDialAllowedPermitsDisabledTrafficClass(t *testing.T) {
	err := EnsureRawDirectDialAllowed(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				string(ProxyClassTargetProbe): false,
			},
		},
	}, ProxyClassTargetProbe, "端口扫描")
	if err != nil {
		t.Fatalf("disabled traffic class should permit existing direct behavior: %v", err)
	}
}

func TestManagedTCPDialerUsesHTTPConnectProxyWhenProxyPoolSelected(t *testing.T) {
	t.Setenv("YOKAN_PROXY_REWRITE_LOOPBACK", "0")
	t.Setenv("YOKAN_PROXY_GATEWAY_ENV_ENABLED", "0")

	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("target listen: %v", err)
	}
	defer targetLn.Close()
	go func() {
		conn, err := targetLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("tcp-ok"))
	}()

	connectSeen := make(chan string, 1)
	proxyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		select {
		case connectSeen <- r.Host:
		default:
		}
		upstream, err := net.Dial("tcp", targetLn.Addr().String())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			upstream.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		client, _, err := hijacker.Hijack()
		if err != nil {
			upstream.Close()
			return
		}
		_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() {
			defer client.Close()
			defer upstream.Close()
			_, _ = io.Copy(client, upstream)
		}()
	}))
	defer proxyServer.Close()

	dialer, decision, err := NewManagedTCPDialer(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				string(ProxyClassTargetProbe): true,
			},
			Proxies: []ProxyPoolProxy{{
				URL:          proxyServer.URL,
				Enabled:      true,
				Status:       "alive",
				LastEgressIP: "203.0.113.8",
				LastDirectIP: "198.51.100.10",
			}},
		},
	}, ManagedTCPDialOptions{TrafficClass: ProxyClassTargetProbe, Module: "端口扫描", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewManagedTCPDialer: %v", err)
	}
	if !decision.UseProxy {
		t.Fatal("expected managed TCP dialer to use proxy")
	}
	requestedTarget := "scan-target.invalid:443"
	conn, err := dialer.DialContext(context.Background(), "tcp", requestedTarget)
	if err != nil {
		t.Fatalf("DialContext through proxy: %v", err)
	}
	defer conn.Close()
	buf := make([]byte, len("tcp-ok"))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read target banner: %v", err)
	}
	if string(buf) != "tcp-ok" {
		t.Fatalf("target banner = %q", string(buf))
	}
	select {
	case got := <-connectSeen:
		if got != requestedTarget {
			t.Fatalf("CONNECT host = %q, want %q", got, requestedTarget)
		}
	case <-time.After(time.Second):
		t.Fatal("expected proxy to receive CONNECT")
	}
}

func TestManagedTCPDialerBlocksNonTCPWhenProxySelected(t *testing.T) {
	dialer, decision, err := NewManagedTCPDialer(&ProxyConfig{
		Configured: true,
		Pool: &ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				string(ProxyClassTargetProbe): true,
			},
			Proxies: []ProxyPoolProxy{{
				URL:          "http://127.0.0.1:18080",
				Enabled:      true,
				Status:       "alive",
				LastEgressIP: "203.0.113.8",
				LastDirectIP: "198.51.100.10",
			}},
		},
	}, ManagedTCPDialOptions{TrafficClass: ProxyClassTargetProbe, Module: "端口扫描", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewManagedTCPDialer: %v", err)
	}
	if !decision.UseProxy {
		t.Fatal("expected proxy decision")
	}
	if _, err := dialer.DialContext(context.Background(), "udp", "example.com:53"); err == nil || !strings.Contains(err.Error(), "仅支持 TCP CONNECT") {
		t.Fatalf("expected UDP to be blocked under proxy mode, got %v", err)
	}
}

func TestEgressCheckURLsPutsReachableProbeFirst(t *testing.T) {
	t.Setenv("YOKAN_PROXY_EGRESS_CHECK_URLS", "")

	got := EgressCheckURLs()
	if len(got) == 0 {
		t.Fatal("EgressCheckURLs() returned no probes")
	}
	if got[0] != "https://ifconfig.me/ip" {
		t.Fatalf("first probe = %q; an unreachable probe in front would burn the budget "+
			"for every proxy check", got[0])
	}
	if got[len(got)-1] != "http://api.ipify.org" {
		t.Fatalf("last probe = %q, want api.ipify.org demoted to a fallback", got[len(got)-1])
	}
}

func TestEgressCheckURLsHonoursEnvOverride(t *testing.T) {
	t.Setenv("YOKAN_PROXY_EGRESS_CHECK_URLS", " https://a.example/ip ,\nhttps://b.example/ip ")

	got := EgressCheckURLs()
	want := []string{"https://a.example/ip", "https://b.example/ip"}
	if len(got) != len(want) {
		t.Fatalf("got %d probes, want %d: %#v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("probe[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestEgressCheckURLsIgnoresBlankOverride(t *testing.T) {
	t.Setenv("YOKAN_PROXY_EGRESS_CHECK_URLS", "   ,  ,  ")

	got := EgressCheckURLs()
	if len(got) == 0 {
		t.Fatal("blank override should fall back to the built-in probe list")
	}
	if got[0] != "https://ifconfig.me/ip" {
		t.Fatalf("first probe = %q, want the built-in list", got[0])
	}
}

func TestCreateDirectHTTPClientBypassesProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")

	client := CreateDirectHTTPClient(time.Second)
	if client == nil {
		t.Fatal("CreateDirectHTTPClient() returned nil")
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", client.Transport)
	}
	if transport.Proxy != nil {
		t.Fatal("direct client must not consult any proxy, environment variables included")
	}
}

func TestFetchEgressIPFallsThroughUnreachableProbe(t *testing.T) {
	// 第一个探测地址永不响应。没有单址限时的话它会吃掉全部预算，后面的地址
	// 就没机会被尝试 —— 这正是 api.ipify.org 在部分网络下的实际表现。
	blackhole := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer blackhole.Close()

	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "203.0.113.77")
	}))
	defer good.Close()

	t.Setenv("YOKAN_PROXY_EGRESS_CHECK_URLS", blackhole.URL+","+good.URL)

	const budget = 4 * time.Second
	client := CreateDirectHTTPClient(budget)
	start := time.Now()
	ip, _, err := fetchEgressIP(client, budget)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("fetchEgressIP: %v", err)
	}
	if ip != "203.0.113.77" {
		t.Fatalf("ip = %q, want %q", ip, "203.0.113.77")
	}
	if elapsed >= budget {
		t.Fatalf("fetchEgressIP took %v; it must fall through to the working probe "+
			"before the overall budget expires", elapsed)
	}
}
