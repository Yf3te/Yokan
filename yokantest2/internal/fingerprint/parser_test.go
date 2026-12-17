package fingerprint

import (
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"yokantest2/internal/models"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

const nacosRawRuleArray = `[
  {
    "confidence": 0.8,
    "content": "Nacos",
    "headers": null,
    "method": "contains",
    "path": "",
    "type": "title"
  },
  {
    "confidence": 0.8,
    "content": "nacos|Nacos",
    "method": "contains",
    "path": "/nacos/",
    "type": "body",
    "status_code": "200"
  },
  {
    "confidence": 0.8,
    "content": "<title>Nacos</title>",
    "headers": null,
    "method": "contains",
    "path": "",
    "type": "body"
  }
]`

func TestParseRawRuleDataArrayInfersNacosRule(t *testing.T) {
	parser := NewFingerprintParser()

	rules, err := parser.ParseFingerprints([]byte(nacosRawRuleArray), "auto")
	if err != nil {
		t.Fatalf("ParseFingerprints returned error: %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("len(rules)=%d want 1", len(rules))
	}
	if rules[0].Name != "Nacos" {
		t.Fatalf("rule name=%q want Nacos", rules[0].Name)
	}

	var ruleData []models.FingerprintRuleData
	if err := json.Unmarshal([]byte(rules[0].Rules), &ruleData); err != nil {
		t.Fatalf("unmarshal imported rules: %v", err)
	}
	if len(ruleData) != 3 {
		t.Fatalf("len(ruleData)=%d want 3", len(ruleData))
	}
	if ruleData[1].Path != "/nacos/" || ruleData[1].StatusCode != "200" {
		t.Fatalf("active rule not preserved: %+v", ruleData[1])
	}
}

func TestNacosActiveRuleMatchesPathStatusAndBody(t *testing.T) {
	engine := &FingerprintEngine{
		RegexCache:       make(map[string]*regexp.Regexp),
		ParsedRulesCache: make(map[uint][]models.FingerprintRuleData),
		Config:           &EngineConfig{EnableFaviconCache: false},
	}
	rule := models.FingerprintRuleData{
		Type:       "body",
		Method:     "contains",
		Content:    "nacos|Nacos",
		Path:       "/nacos/",
		StatusCode: "200",
		Confidence: 0.8,
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/nacos/", nil)
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: req}
	evidence := map[string]string{}

	if !engine.MatchRule(resp, `<html><title>Nacos</title><body>Nacos console</body></html>`, &rule, evidence) {
		t.Fatalf("expected Nacos active rule to match, evidence=%v", evidence)
	}
	if evidence["matched_path"] != "/nacos/" || evidence["status_code"] != "200" {
		t.Fatalf("missing path/status evidence: %v", evidence)
	}
}

func TestScanTargetRoot403StillFindsNacosByActiveProbe(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nacos/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>Nacos</title></head><body>Nacos console</body></html>`))
		case "/":
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	engine := newTestFingerprintEngineWithNacosRule(server.Client())
	result, err := engine.scanTargetWithClient(server.URL, 0, 0, server.Client(), &EngineConfig{
		RequestDelay:       0,
		MaxBodySize:        20000,
		EnableFaviconCache: false,
	})
	if err != nil {
		t.Fatalf("scanTargetWithClient returned error: %v", err)
	}
	if !strings.Contains(strings.ToLower(result.Fingerprints), "nacos") {
		t.Fatalf("expected active probe to include Nacos fingerprint, got %s", result.Fingerprints)
	}
}

func TestMatchFaviconUsesProvidedManagedClient(t *testing.T) {
	iconBody := []byte("proxied favicon bytes")
	sum := md5.Sum(iconBody)
	expectedMD5 := hex.EncodeToString(sum[:])
	called := false
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		called = true
		if req.URL.String() != "http://example.test/favicon.ico" {
			t.Fatalf("unexpected favicon URL: %s", req.URL.String())
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{},
			Body:       io.NopCloser(strings.NewReader(string(iconBody))),
			Request:    req,
		}, nil
	})}
	engine := &FingerprintEngine{
		Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			t.Fatalf("engine default client should not be used")
			return nil, nil
		})},
		FaviconCache: make(map[string]*FaviconCacheItem),
		Config: &EngineConfig{
			EnableFaviconCache: false,
		},
	}
	rule := &models.FingerprintRuleData{Type: "favicon", Method: "md5", Content: expectedMD5}
	if !engine.matchFaviconWithClient("http://example.test/path", rule, map[string]string{}, client) {
		t.Fatalf("expected favicon rule to match through provided client")
	}
	if !called {
		t.Fatalf("provided managed client was not called")
	}
}

func newTestFingerprintEngineWithNacosRule(client *http.Client) *FingerprintEngine {
	ruleData := []models.FingerprintRuleData{{
		Type:       "body",
		Method:     "contains",
		Content:    "nacos|Nacos",
		Path:       "/nacos/",
		StatusCode: "200",
		Confidence: 0.8,
	}}
	rulesJSON, _ := json.Marshal(ruleData)
	engine := &FingerprintEngine{
		Client:           client,
		Rules:            []*models.FingerprintRule{{ID: 1, Name: "Nacos", Category: "web_app", Rules: string(rulesJSON), Priority: 5}},
		RulesByType:      make(map[string][]*models.FingerprintRule),
		RegexCache:       make(map[string]*regexp.Regexp),
		ParsedRulesCache: make(map[uint][]models.FingerprintRuleData),
		FaviconCache:     make(map[string]*FaviconCacheItem),
		Config: &EngineConfig{
			RequestDelay:       0,
			MaxBodySize:        20000,
			EnableFaviconCache: false,
		},
	}
	engine.preprocessRules()
	return engine
}
