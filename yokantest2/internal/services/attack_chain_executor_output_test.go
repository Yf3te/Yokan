package services

import "testing"

func TestNormalizeToolExecutionOutputHandlesSmartTargetLegacyOutput(t *testing.T) {
	response := map[string]interface{}{
		"success": true,
		"output":  "example.com [主域名]\n1.1.1.1 [IP地址]\nhttps://app.example.com [URL]\n示例科技有限公司 [组织机构名]",
	}

	data, output := normalizeToolExecutionOutput("智能目标处理器", response)

	if output == "" {
		t.Fatalf("expected output text to be preserved")
	}
	if len(data) != 4 {
		t.Fatalf("expected 4 normalized items, got %d", len(data))
	}

	first, ok := data[0].(map[string]interface{})
	if !ok {
		t.Fatalf("expected first item to be a map, got %T", data[0])
	}
	if first["type"] != "domain" || first["domain"] != "example.com" {
		t.Fatalf("expected first item to be normalized domain, got %#v", first)
	}
}

func TestNormalizeToolExecutionOutputHandlesNestedStructuredPayload(t *testing.T) {
	response := map[string]interface{}{
		"success": true,
		"data": map[string]interface{}{
			"data": map[string]interface{}{
				"domains": []interface{}{"example.com"},
				"ips":     []interface{}{"1.1.1.1"},
				"urls":    []interface{}{"https://app.example.com"},
			},
		},
	}

	data, _ := normalizeToolExecutionOutput("智能目标处理器", response)

	if len(data) != 3 {
		t.Fatalf("expected nested payload to normalize into 3 items, got %d", len(data))
	}
}

func TestEffectiveAcceptedTypesForDomainResolveAddsDomainFallback(t *testing.T) {
	accepted := effectiveAcceptedTypesForTool("域名解析", []string{"subdomain_result"})

	if !containsType(accepted, "subdomain_result") {
		t.Fatalf("expected subdomain_result to remain accepted, got %#v", accepted)
	}
	if !containsType(accepted, "domain") {
		t.Fatalf("expected domain fallback for 域名解析, got %#v", accepted)
	}
}

func TestSelectDataForDomainResolveFallsBackToDomain(t *testing.T) {
	executor := &AttackChainExecutor{}
	node := &ToolNodeExecution{
		Name:          "域名解析",
		AcceptedTypes: []string{"subdomain_result"},
	}
	pool := map[string][]interface{}{
		"domain": {
			map[string]interface{}{"type": "domain", "domain": "example.com", "value": "example.com"},
		},
	}

	selected := executor.selectDataForTool(node, pool)

	if len(selected) != 1 {
		t.Fatalf("expected domain fallback input, got %d items: %#v", len(selected), selected)
	}
	item, ok := selected[0].(map[string]interface{})
	if !ok {
		t.Fatalf("expected selected item to be map, got %T", selected[0])
	}
	if item["domain"] != "example.com" {
		t.Fatalf("expected example.com domain input, got %#v", item)
	}
}

func TestNormalizePartialToolPayloadExpandsSubdomainEnvelope(t *testing.T) {
	payload := map[string]interface{}{
		"type":       "subdomain_result",
		"domain":     "example.com",
		"subdomains": []interface{}{"a.example.com", "b.example.com"},
		"value":      "example.com",
	}

	items := normalizePartialToolPayload("子域名收集", "subdomain_result", payload)

	if len(items) != 2 {
		t.Fatalf("expected two expanded subdomain results, got %d: %#v", len(items), items)
	}
	first, ok := items[0].(map[string]interface{})
	if !ok {
		t.Fatalf("expected map item, got %T", items[0])
	}
	if first["type"] != "subdomain_result" || first["subdomain"] != "a.example.com" || first["domain"] != "example.com" {
		t.Fatalf("unexpected expanded subdomain item: %#v", first)
	}
}

func TestNormalizePartialToolPayloadMapsKnownPartialTypes(t *testing.T) {
	cases := []struct {
		name     string
		dataType string
		payload  map[string]interface{}
		wantType string
		wantKey  string
		wantVal  string
	}{
		{
			name:     "dns partial keeps dns_result and extracts ip value",
			dataType: "dns_result",
			payload: map[string]interface{}{
				"type":   "dns_result",
				"domain": "example.com",
				"result": map[string]interface{}{"unique_ips": []interface{}{"1.1.1.1"}},
				"value":  "example.com",
			},
			wantType: "dns_result",
			wantKey:  "domain",
			wantVal:  "example.com",
		},
		{
			name:     "target partial becomes domain",
			dataType: "target_result",
			payload:  map[string]interface{}{"type": "target_result", "value": "example.com", "label": "主域名", "output": "example.com [主域名]"},
			wantType: "domain",
			wantKey:  "domain",
			wantVal:  "example.com",
		},
		{
			name:     "url constructor partial becomes url",
			dataType: "url_result",
			payload:  map[string]interface{}{"type": "url_result", "url": "https://example.com", "value": "https://example.com"},
			wantType: "url",
			wantKey:  "url",
			wantVal:  "https://example.com",
		},
		{
			name:     "url alive partial becomes alive_url",
			dataType: "url_alive_result",
			payload:  map[string]interface{}{"type": "url_alive_result", "url": "https://example.com", "value": "https://example.com", "status_code": 200},
			wantType: "alive_url",
			wantKey:  "url",
			wantVal:  "https://example.com",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			items := normalizePartialToolPayload("测试工具", tc.dataType, tc.payload)
			if len(items) == 0 {
				t.Fatalf("expected normalized items")
			}
			item, ok := items[0].(map[string]interface{})
			if !ok {
				t.Fatalf("expected map item, got %T", items[0])
			}
			if item["type"] != tc.wantType || item[tc.wantKey] != tc.wantVal {
				t.Fatalf("unexpected item: %#v", item)
			}
		})
	}
}

func TestNormalizePartialToolPayloadMarksFailedURLAliveAsProbeResult(t *testing.T) {
	items := normalizePartialToolPayload("URL测活", "url_alive_result", map[string]interface{}{
		"type":        "url_alive_result",
		"url":         "https://down.example.com",
		"value":       "https://down.example.com",
		"status_code": 0,
		"error":       "timeout",
	})

	if len(items) != 1 {
		t.Fatalf("expected one probe result, got %d", len(items))
	}
	item, ok := items[0].(map[string]interface{})
	if !ok {
		t.Fatalf("expected map item, got %T", items[0])
	}
	if item["type"] != "url_probe_result" {
		t.Fatalf("expected failed URL probe not to feed alive_url consumers, got %#v", item)
	}
}
