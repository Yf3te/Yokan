package services

import "testing"

func TestBuildDisplayDataPoolTrimsLargeSets(t *testing.T) {
	input := make(map[string][]interface{})
	large := make([]interface{}, 0, persistedDisplayDataPoolLimit+75)
	for i := 0; i < persistedDisplayDataPoolLimit+75; i++ {
		large = append(large, map[string]interface{}{"value": i})
	}
	input["domain"] = large

	snapshot := buildDisplayDataPool(input)
	got := snapshot["domain"]

	if len(input["domain"]) != persistedDisplayDataPoolLimit+75 {
		t.Fatalf("input should remain unchanged, got %d", len(input["domain"]))
	}
	if len(got) != persistedDisplayDataPoolLimit {
		t.Fatalf("expected trimmed snapshot size %d, got %d", persistedDisplayDataPoolLimit, len(got))
	}

	first, ok := got[0].(map[string]interface{})
	if !ok {
		t.Fatalf("expected first snapshot item to be a map, got %T", got[0])
	}
	if first["value"] != 75 {
		t.Fatalf("expected snapshot to keep the most recent items, got first value %#v", first["value"])
	}
}

func TestExecutionContextLiveDataPoolKeepsDisplaySnapshotAndFullCounts(t *testing.T) {
	ec := &ExecutionContext{}
	input := make(map[string][]interface{})
	large := make([]interface{}, 0, persistedDisplayDataPoolLimit+25)
	for i := 0; i < persistedDisplayDataPoolLimit+25; i++ {
		large = append(large, map[string]interface{}{"value": i})
	}
	input["subdomain_result"] = large
	input["domain"] = []interface{}{map[string]interface{}{"value": "example.com"}}

	ec.UpdateLiveDataPool(input)

	snapshot := ec.SnapshotDataPool()
	if snapshot == nil {
		t.Fatalf("expected snapshot")
	}

	subdomains, ok := snapshot["subdomain_result"].([]interface{})
	if !ok {
		t.Fatalf("expected subdomain_result slice, got %T", snapshot["subdomain_result"])
	}
	if len(subdomains) != persistedDisplayDataPoolLimit {
		t.Fatalf("expected live display snapshot cap %d, got %d", persistedDisplayDataPoolLimit, len(subdomains))
	}
	first, ok := subdomains[0].(map[string]interface{})
	if !ok {
		t.Fatalf("expected first snapshot item to be a map, got %T", subdomains[0])
	}
	if first["value"] != 25 {
		t.Fatalf("expected live display snapshot to keep latest items, got first value %#v", first["value"])
	}

	counts := ec.SnapshotDataPoolCounts()
	if got := counts["subdomain_result"]; got != persistedDisplayDataPoolLimit+25 {
		t.Fatalf("expected full subdomain count %d, got %d", persistedDisplayDataPoolLimit+25, got)
	}
	if got := counts["domain"]; got != 1 {
		t.Fatalf("expected full domain count 1, got %d", got)
	}
}
