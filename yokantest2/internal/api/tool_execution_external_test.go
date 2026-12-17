package api

import (
	"strings"
	"testing"

	"yokantest2/internal/models"
	"yokantest2/internal/utils"
)

func TestExternalToolProxyEnvFailsClosedWhenPoolHasNoUsableProxy(t *testing.T) {
	_, err := externalToolProxyEnvForConfig(&utils.ProxyConfig{
		Configured: true,
		Pool: &utils.ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				string(utils.ProxyClassTargetProbe): true,
			},
		},
	})
	if err == nil {
		t.Fatal("external tools must not run without proxy env when an enabled pool has no usable proxy")
	}
	if !strings.Contains(err.Error(), "代理池无可用代理") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestExternalToolProxyEnvUsesVerifiedPoolProxy(t *testing.T) {
	env, err := externalToolProxyEnvForConfig(&utils.ProxyConfig{
		Configured: true,
		Pool: &utils.ProxyPoolConfig{
			Enabled: true,
			ApplyTo: map[string]bool{
				string(utils.ProxyClassTargetProbe): true,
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
		t.Fatalf("resolve proxy env: %v", err)
	}
	joined := strings.Join(env, "\n")
	if !strings.Contains(joined, "HTTP_PROXY=http://127.0.0.1:18080") ||
		!strings.Contains(joined, "ALL_PROXY=http://127.0.0.1:18080") {
		t.Fatalf("proxy env missing selected proxy: %v", env)
	}
}

func TestMergeCommandEnvironmentOverridesInheritedProxy(t *testing.T) {
	merged := mergeCommandEnvironment(
		[]string{"PATH=/usr/bin", "HTTP_PROXY=http://old.invalid:1", "NO_PROXY=old"},
		[]string{"HTTP_PROXY=http://127.0.0.1:18080", "NO_PROXY=localhost"},
	)
	joined := strings.Join(merged, "\n")
	if strings.Contains(joined, "old.invalid") || strings.Contains(joined, "NO_PROXY=old") {
		t.Fatalf("stale proxy environment survived merge: %v", merged)
	}
	if !strings.Contains(joined, "PATH=/usr/bin") ||
		!strings.Contains(joined, "HTTP_PROXY=http://127.0.0.1:18080") ||
		!strings.Contains(joined, "NO_PROXY=localhost") {
		t.Fatalf("merged environment missing expected values: %v", merged)
	}
}

func TestExternalToolRequestToParamsKeepsDebugLimits(t *testing.T) {
	req := ExternalToolExecuteRequest{
		ToolName:    "demo",
		Command:     "-u {value}",
		Input:       "https://example.com",
		FastOutput:  true,
		OutputLimit: 1234,
		SessionID:   "s1",
	}
	params := req.toParams()
	if params["command"] != req.Command {
		t.Fatalf("command not copied: %#v", params["command"])
	}
	if params["input"] != req.Input {
		t.Fatalf("input not copied: %#v", params["input"])
	}
	if params["_debug_fast_output"] != true {
		t.Fatalf("fast output flag missing: %#v", params["_debug_fast_output"])
	}
	if params["_debug_output_limit"] != req.OutputLimit {
		t.Fatalf("output limit missing: %#v", params["_debug_output_limit"])
	}
	if params["_session_id"] != req.SessionID {
		t.Fatalf("session id missing: %#v", params["_session_id"])
	}
}

func TestCompactExternalToolResultTruncatesOutput(t *testing.T) {
	params := map[string]interface{}{"_debug_output_limit": 2048}
	result := map[string]interface{}{
		"success": true,
		"message": "ok",
		"output":  string(make([]byte, 5000)),
		"command": "demo",
	}
	compact := compactExternalToolResult(result, params, 0, nilSafeToolForTest())
	output, _ := compact["output"].(string)
	if len(output) > 2300 {
		t.Fatalf("output was not compacted: %d", len(output))
	}
	if compact["output_truncated"] != true {
		t.Fatalf("expected output_truncated=true, got %#v", compact["output_truncated"])
	}
}

func nilSafeToolForTest() *models.Tool {
	return &models.Tool{ID: 1, Name: "demo", ExecutionType: "external"}
}
