package nuclei

import (
	"strings"
	"testing"

	"yokantest2/internal/utils"
)

func TestNucleiManagedProxyOptionsUsesVerifiedTargetProxy(t *testing.T) {
	cfg := &utils.ProxyConfig{
		Configured: true,
		Pool: &utils.ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				string(utils.ProxyClassTargetProbe): true,
			},
			Proxies: []utils.ProxyPoolProxy{{
				URL:          "http://127.0.0.1:18181",
				Enabled:      true,
				Status:       "alive",
				LastEgressIP: "203.0.113.8",
				LastDirectIP: "198.51.100.10",
			}},
		},
	}

	options, decision, err := nucleiManagedProxyOptions(cfg)
	if err != nil {
		t.Fatalf("nucleiManagedProxyOptions() error = %v", err)
	}
	if !decision.UseProxy {
		t.Fatalf("decision.UseProxy = false, want true")
	}
	if decision.ProxyURL != "http://127.0.0.1:18181" {
		t.Fatalf("decision.ProxyURL = %q", decision.ProxyURL)
	}
	if len(options) != 1 {
		t.Fatalf("len(options) = %d, want 1", len(options))
	}
}

func TestNucleiManagedProxyOptionsUsesGatewayWhenEnabled(t *testing.T) {
	t.Setenv("YOKAN_PROXY_GATEWAY_ENV_ENABLED", "true")
	t.Setenv("YOKAN_PROXY_GATEWAY_HTTP_URL", "http://127.0.0.1:18080")

	cfg := &utils.ProxyConfig{
		Configured: true,
		Pool: &utils.ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				string(utils.ProxyClassTargetProbe): true,
			},
			Proxies: []utils.ProxyPoolProxy{{
				URL:          "http://198.51.100.10:8888",
				Enabled:      true,
				Status:       "alive",
				LastEgressIP: "203.0.113.8",
				LastDirectIP: "198.51.100.10",
			}},
		},
	}

	options, decision, err := nucleiManagedProxyOptions(cfg)
	if err != nil {
		t.Fatalf("nucleiManagedProxyOptions() error = %v", err)
	}
	if decision.ProxyURL != "http://127.0.0.1:18080" {
		t.Fatalf("decision.ProxyURL = %q, want gateway", decision.ProxyURL)
	}
	if len(options) != 1 {
		t.Fatalf("len(options) = %d, want 1", len(options))
	}
}

func TestNucleiManagedProxyOptionsFailsClosedWithoutUsableProxy(t *testing.T) {
	cfg := &utils.ProxyConfig{
		Configured: true,
		Pool: &utils.ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				string(utils.ProxyClassTargetProbe): true,
			},
			Proxies: []utils.ProxyPoolProxy{{
				URL:     "http://127.0.0.1:18182",
				Enabled: true,
				Status:  "dead",
			}},
		},
	}

	_, _, err := nucleiManagedProxyOptions(cfg)
	if err == nil {
		t.Fatal("nucleiManagedProxyOptions() error = nil, want fail-closed error")
	}
	if !strings.Contains(err.Error(), "代理池无可用代理") {
		t.Fatalf("error = %q, want unavailable proxy pool message", err)
	}
}
