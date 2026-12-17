package crawler

import (
	"testing"

	"yokantest2/internal/utils"
)

func TestResolveXiaolanbenBrowserProxyUsesManagedPool(t *testing.T) {
	server, err := resolveXiaolanbenBrowserProxyServer(&utils.ProxyConfig{
		Configured: true,
		Pool: &utils.ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				string(utils.ProxyClassThirdPartyAPI): true,
			},
			Proxies: []utils.ProxyPoolProxy{{
				URL:          "http://127.0.0.1:18080",
				Enabled:      true,
				Status:       "alive",
				LastEgressIP: "203.0.113.8",
				LastDirectIP: "198.51.100.10",
			}},
		},
	})
	if err != nil {
		t.Fatalf("resolve browser proxy: %v", err)
	}
	if server != "http://127.0.0.1:18080" {
		t.Fatalf("unexpected browser proxy: %q", server)
	}
}

func TestResolveXiaolanbenBrowserProxyFailsClosed(t *testing.T) {
	_, err := resolveXiaolanbenBrowserProxyServer(&utils.ProxyConfig{
		Configured: true,
		Pool: &utils.ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				string(utils.ProxyClassThirdPartyAPI): true,
			},
		},
	})
	if err == nil {
		t.Fatal("xiaolanben browser must fail closed when the enabled pool has no usable proxy")
	}
}
