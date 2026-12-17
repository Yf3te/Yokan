package services

import "testing"

func TestNormalizeDNSOutputItemsFromToolDataPreservesDomainOnIPRows(t *testing.T) {
	items := normalizeDNSOutputItemsFromToolData(map[string]interface{}{
		"results": []interface{}{
			map[string]interface{}{
				"domain":  "api.example.com",
				"ip":      "1.1.1.1",
				"all_ips": []interface{}{"1.1.1.1", "1.1.1.2"},
			},
		},
	}, "域名解析")

	if len(items) != 2 {
		t.Fatalf("expected 2 DNS IP rows, got %d: %#v", len(items), items)
	}

	for _, raw := range items {
		item, ok := raw.(map[string]interface{})
		if !ok {
			t.Fatalf("expected map item, got %T", raw)
		}
		if item["type"] != "dns_result" {
			t.Fatalf("expected dns_result type, got %#v", item["type"])
		}
		if item["domain"] != "api.example.com" {
			t.Fatalf("expected domain preserved, got %#v in %#v", item["domain"], item)
		}
		if item["ip"] == "" || item["main_ip"] == "" {
			t.Fatalf("expected ip/main_ip populated: %#v", item)
		}
	}
}

func TestCollectDomainsFromDNSItemIgnoresIPValues(t *testing.T) {
	domains := collectDomainsFromDNSItem(map[string]interface{}{
		"domain":  "api.example.com",
		"value":   "1.1.1.1",
		"domains": []interface{}{"api.example.com", "www.example.com"},
	})

	if len(domains) != 2 {
		t.Fatalf("expected two real domains, got %#v", domains)
	}
	for _, domain := range domains {
		if domain == "1.1.1.1" {
			t.Fatalf("IP value should not be treated as domain: %#v", domains)
		}
	}
}
