package api

import (
	"testing"

	"yokantest2/internal/models"
)

func TestSimplifyToolParametersPreservesInternalRuntimeKeys(t *testing.T) {
	tool := models.Tool{
		Name:        "子域名收集",
		Concurrency: 50,
		Timeout:     180,
	}

	params := SimplifyToolParameters(tool, map[string]interface{}{
		"domain":        "example.com",
		"_progress_key": "attack_chain_tool:exec_x:node_y",
		"_session_id":   "exec_x",
	})

	if got := params["_progress_key"]; got != "attack_chain_tool:exec_x:node_y" {
		t.Fatalf("expected _progress_key to be preserved, got %#v", got)
	}
	if got := params["_session_id"]; got != "exec_x" {
		t.Fatalf("expected _session_id to be preserved, got %#v", got)
	}
	if got := params["domain"]; got != "example.com" {
		t.Fatalf("expected simplified domain param to survive, got %#v", got)
	}
}
