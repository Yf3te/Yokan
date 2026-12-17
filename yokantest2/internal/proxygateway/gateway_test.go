package proxygateway

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/proxy"

	"yokantest2/internal/utils"
)

func TestHTTPGatewayTunnelsThroughProxyPool(t *testing.T) {
	targetHits := int32(0)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&targetHits, 1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	upstreamAddr, upstreamHits := startConnectProxy(t)
	writeGatewayProxyConfig(t, "http://"+upstreamAddr)

	httpAddr := freeAddr(t)
	g := New(Config{Enabled: true, HTTPAddr: httpAddr, MaxAttempts: 2, DialTimeout: 3 * time.Second}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := g.Start(ctx); err != nil {
		t.Fatalf("gateway start: %v", err)
	}
	defer g.Close()

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(urlMustParse("http://" + httpAddr)),
		},
	}
	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("client get through gateway: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body = %q", string(body))
	}
	if atomic.LoadInt32(upstreamHits) == 0 {
		t.Fatal("expected upstream proxy to receive CONNECT")
	}
	if atomic.LoadInt32(&targetHits) != 1 {
		t.Fatalf("target hits = %d", targetHits)
	}
}

func TestHTTPGatewayUsesRequestTrafficClass(t *testing.T) {
	targetHits := int32(0)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&targetHits, 1)
		_, _ = w.Write([]byte("subdomain-ok"))
	}))
	defer target.Close()

	upstreamAddr, upstreamHits := startConnectProxy(t)
	writeGatewayRawConfig(t, map[string]any{
		"proxy_pool": map[string]any{
			"enabled": true,
			"apply_to": map[string]any{
				"target_probe": false,
				"subdomain":    true,
			},
			"proxies": []any{
				map[string]any{
					"id":             "px-subdomain",
					"url":            "http://" + upstreamAddr,
					"enabled":        true,
					"status":         "alive",
					"last_egress_ip": "203.0.113.30",
					"last_direct_ip": "198.51.100.20",
				},
			},
		},
	})

	httpAddr := freeAddr(t)
	g := New(Config{
		Enabled:      true,
		HTTPAddr:     httpAddr,
		TrafficClass: utils.ProxyClassTargetProbe,
		MaxAttempts:  2,
		DialTimeout:  3 * time.Second,
	}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := g.Start(ctx); err != nil {
		t.Fatalf("gateway start: %v", err)
	}
	defer g.Close()

	client := target.Client()
	transport := client.Transport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(urlMustParse("http://" + httpAddr))
	transport.ProxyConnectHeader = http.Header{
		utils.ManagedProxyTrafficClassHeader: []string{string(utils.ProxyClassSubdomain)},
	}
	client.Transport = transport
	client.Timeout = 5 * time.Second

	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("client get through classified gateway: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "subdomain-ok" {
		t.Fatalf("body = %q", string(body))
	}
	if atomic.LoadInt32(upstreamHits) == 0 {
		t.Fatal("expected subdomain-class request to use upstream proxy")
	}
	if atomic.LoadInt32(&targetHits) != 1 {
		t.Fatalf("target hits = %d", targetHits)
	}
}

func TestSOCKSGatewayTunnelsThroughProxyPool(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("socks-ok"))
	}))
	defer target.Close()

	upstreamAddr, upstreamHits := startConnectProxy(t)
	writeGatewayProxyConfig(t, "http://"+upstreamAddr)

	socksAddr := freeAddr(t)
	g := New(Config{Enabled: true, SOCKSAddr: socksAddr, MaxAttempts: 2, DialTimeout: 3 * time.Second}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := g.Start(ctx); err != nil {
		t.Fatalf("gateway start: %v", err)
	}
	defer g.Close()

	dialer, err := proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct)
	if err != nil {
		t.Fatalf("socks dialer: %v", err)
	}
	targetHost := strings.TrimPrefix(target.URL, "http://")
	conn, err := dialer.Dial("tcp", targetHost)
	if err != nil {
		t.Fatalf("dial through socks gateway: %v", err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", targetHost)
	raw, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if !strings.Contains(string(raw), "socks-ok") {
		t.Fatalf("unexpected response: %s", string(raw))
	}
	if atomic.LoadInt32(upstreamHits) == 0 {
		t.Fatal("expected upstream proxy to receive CONNECT")
	}
}

func TestGatewayFailsClosedWithoutUsableProxy(t *testing.T) {
	targetHits := int32(0)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&targetHits, 1)
		_, _ = w.Write([]byte("must-not-hit"))
	}))
	defer target.Close()
	writeGatewayRawConfig(t, map[string]any{
		"proxy_pool": map[string]any{
			"enabled":  true,
			"apply_to": map[string]any{"target_probe": true},
			"proxies":  []any{},
		},
	})

	httpAddr := freeAddr(t)
	g := New(Config{Enabled: true, HTTPAddr: httpAddr, MaxAttempts: 2, DialTimeout: time.Second}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := g.Start(ctx); err != nil {
		t.Fatalf("gateway start: %v", err)
	}
	defer g.Close()

	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(urlMustParse("http://" + httpAddr)),
		},
	}
	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("expected gateway HTTP error response, got transport error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if atomic.LoadInt32(&targetHits) != 0 {
		t.Fatalf("gateway leaked direct request to target")
	}
}

func TestGatewaySkipsSelfProxyCandidates(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	httpAddr := freeAddr(t)
	upstreamAddr, upstreamHits := startConnectProxy(t)
	writeGatewayRawConfig(t, map[string]any{
		"proxy_pool": map[string]any{
			"enabled":  true,
			"strategy": "round_robin",
			"apply_to": map[string]any{"target_probe": true},
			"proxies": []any{
				map[string]any{
					"id":             "px-self",
					"url":            "http://" + httpAddr,
					"enabled":        true,
					"status":         "alive",
					"last_egress_ip": "203.0.113.11",
					"last_direct_ip": "198.51.100.20",
				},
				map[string]any{
					"id":             "px-upstream",
					"url":            "http://" + upstreamAddr,
					"enabled":        true,
					"status":         "alive",
					"last_egress_ip": "203.0.113.12",
					"last_direct_ip": "198.51.100.20",
				},
			},
		},
	})

	g := New(Config{Enabled: true, HTTPAddr: httpAddr, MaxAttempts: 2, DialTimeout: 3 * time.Second}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := g.Start(ctx); err != nil {
		t.Fatalf("gateway start: %v", err)
	}
	defer g.Close()

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(urlMustParse("http://" + httpAddr)),
		},
	}
	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("client get through gateway: %v", err)
	}
	_ = resp.Body.Close()
	if atomic.LoadInt32(upstreamHits) == 0 {
		t.Fatal("expected non-self upstream proxy to receive CONNECT")
	}
	status := g.Status()
	if status.UpstreamCount != 1 {
		t.Fatalf("upstream count = %d, want only non-self candidate", status.UpstreamCount)
	}
}

func TestGatewayTreatsDockerHostGatewayPortAsSelf(t *testing.T) {
	g := New(Config{
		Enabled:   true,
		SOCKSAddr: "0.0.0.0:10808",
		HTTPAddr:  "0.0.0.0:18080",
	}, nil)

	for _, raw := range []string{
		"http://127.0.0.1:18080",
		"http://0.0.0.0:18080",
		"http://host.docker.internal:18080",
		"socks5://host.docker.internal:10808",
	} {
		if !g.isSelfProxy(raw) {
			t.Fatalf("expected %s to be treated as self gateway", raw)
		}
	}
	for _, raw := range []string{
		"http://host.docker.internal:18081",
		"http://example.com:18080",
		"socks5://127.0.0.1:10809",
	} {
		if g.isSelfProxy(raw) {
			t.Fatalf("did not expect %s to be treated as self gateway", raw)
		}
	}
}

func startConnectProxy(t *testing.T) (string, *int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	var hits int32
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					_ = c.Close()
					return
				}
				atomic.AddInt32(&hits, 1)
				target, err := net.Dial("tcp", req.Host)
				if err != nil {
					_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					_ = c.Close()
					return
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				pipeConns(c, target)
			}(conn)
		}
	}()
	return ln.Addr().String(), &hits
}

func writeGatewayProxyConfig(t *testing.T, proxyURL string) {
	t.Helper()
	writeGatewayRawConfig(t, map[string]any{
		"proxy_pool": map[string]any{
			"enabled":  true,
			"strategy": "round_robin",
			"apply_to": map[string]any{"target_probe": true},
			"proxies": []any{
				map[string]any{
					"id":             "px-test",
					"url":            proxyURL,
					"enabled":        true,
					"status":         "alive",
					"last_egress_ip": "203.0.113.10",
					"last_direct_ip": "198.51.100.20",
				},
			},
		},
	})
}

func writeGatewayRawConfig(t *testing.T, cfg map[string]any) {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0755); err != nil {
		t.Fatalf("mkdir data: %v", err)
	}
	data, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(dir, "data", "global-config.json"), data, 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	utils.ResetProxyCache()
	t.Cleanup(utils.ResetProxyCache)
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free addr: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func urlMustParse(raw string) *url.URL {
	parsed, err := url.Parse(raw)
	if err != nil {
		panic(err)
	}
	return parsed
}
