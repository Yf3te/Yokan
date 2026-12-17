package api

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"yokantest2/internal/utils"
)

func TestExtractProxyURLsWithDefaultScheme(t *testing.T) {
	t.Parallel()

	input := strings.Join([]string{
		"1.1.1.1:1080",
		"2.2.2.2:8080",
		"socks5://3.3.3.3:1080",
		"http://4.4.4.4:3128",
	}, "\n")

	got := extractProxyURLsWithDefaultScheme(input, "socks5")
	want := []string{
		"socks5://1.1.1.1:1080",
		"socks5://2.2.2.2:8080",
		"http://4.4.4.4:3128",
		"socks5://3.3.3.3:1080",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d proxies, want %d: %#v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("proxy[%d] = %q, want %q; all=%#v", i, got[i], want[i], got)
		}
	}
}

func TestExtractProxyURLsDefaultsToHTTP(t *testing.T) {
	t.Parallel()

	got := extractProxyURLs("5.5.5.5:8080\nsocks4://6.6.6.6:1080")
	want := []string{"http://5.5.5.5:8080", "socks4://6.6.6.6:1080"}
	if len(got) != len(want) {
		t.Fatalf("got %d proxies, want %d: %#v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("proxy[%d] = %q, want %q; all=%#v", i, got[i], want[i], got)
		}
	}
}

func TestMergeProxyBucketsInterleavesProtocols(t *testing.T) {
	t.Parallel()

	got := mergeProxyBuckets(6, [][]string{
		{"http://1.1.1.1:8080", "http://1.1.1.2:8080", "http://1.1.1.3:8080"},
		{"socks4://2.2.2.1:1080", "socks4://2.2.2.2:1080"},
		{"socks5://3.3.3.1:1080", "socks5://3.3.3.2:1080"},
	})
	want := []string{
		"http://1.1.1.1:8080",
		"socks4://2.2.2.1:1080",
		"socks5://3.3.3.1:1080",
		"http://1.1.1.2:8080",
		"socks4://2.2.2.2:1080",
		"socks5://3.3.3.2:1080",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d proxies, want %d: %#v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("proxy[%d] = %q, want %q; all=%#v", i, got[i], want[i], got)
		}
	}
}

func TestProxyPoolSearchEngineQueriesTargetNoAuthSocks5(t *testing.T) {
	t.Parallel()

	if !strings.Contains(proxyPoolFOFASocks5NoAuthQuery, `protocol=="socks5"`) ||
		!strings.Contains(proxyPoolFOFASocks5NoAuthQuery, `country="CN"`) ||
		!strings.Contains(proxyPoolFOFASocks5NoAuthQuery, `Method:No Authentication`) {
		t.Fatalf("unexpected FOFA proxy query: %s", proxyPoolFOFASocks5NoAuthQuery)
	}
	if !strings.Contains(proxyPoolQuakeSocks5NoAuthQuery, `service:socks5`) ||
		!strings.Contains(proxyPoolQuakeSocks5NoAuthQuery, `country: "CN"`) ||
		!strings.Contains(proxyPoolQuakeSocks5NoAuthQuery, `No authentication`) {
		t.Fatalf("unexpected Quake proxy query: %s", proxyPoolQuakeSocks5NoAuthQuery)
	}
	if !strings.Contains(proxyPoolHunterSocks5NoAuthQuery, `protocol="socks5"`) ||
		!strings.Contains(proxyPoolHunterSocks5NoAuthQuery, `country="CN"`) ||
		!strings.Contains(proxyPoolHunterSocks5NoAuthQuery, `No authentication`) {
		t.Fatalf("unexpected Hunter proxy query: %s", proxyPoolHunterSocks5NoAuthQuery)
	}
}

func TestProxyPoolBatchTestCreatesCompletedTaskForEmptyPool(t *testing.T) {
	t.Parallel()

	handler := NewProxyPoolHandler()
	handler.ConfigPath = filepath.Join(t.TempDir(), "global-config.json")
	cfg := utils.DefaultProxyPoolConfig()
	cfg.Proxies = []utils.ProxyPoolProxy{}

	task := handler.startProxyPoolTestTask(cfg)
	if task.TaskID == "" {
		t.Fatal("expected task id")
	}
	if task.Status != "completed" {
		t.Fatalf("status = %q, want completed", task.Status)
	}
	if task.Message == "" {
		t.Fatal("expected completed task message")
	}
	if task.Enabled != 0 || task.Processed != 0 {
		t.Fatalf("unexpected progress: enabled=%d processed=%d", task.Enabled, task.Processed)
	}

	snapshot := handler.proxyPoolTestTaskSnapshot(task.TaskID)
	if snapshot == nil {
		t.Fatal("expected task snapshot")
	}
	if snapshot.TaskID != task.TaskID || snapshot.Status != "completed" {
		t.Fatalf("snapshot = %#v, want completed task %s", snapshot, task.TaskID)
	}

	data, err := os.ReadFile(handler.ConfigPath)
	if err != nil {
		t.Fatalf("read persisted task: %v", err)
	}
	var globalConfig map[string]interface{}
	if err := json.Unmarshal(data, &globalConfig); err != nil {
		t.Fatalf("decode persisted task: %v", err)
	}
	if _, ok := globalConfig[proxyPoolTestTaskConfigKey]; !ok {
		t.Fatalf("expected %q in global config: %#v", proxyPoolTestTaskConfigKey, globalConfig)
	}
}

func TestProxyPoolBatchTaskRecoversRunningSnapshot(t *testing.T) {
	t.Parallel()

	configPath := filepath.Join(t.TempDir(), "global-config.json")
	cfg := utils.DefaultProxyPoolConfig()
	cfg.Proxies = []utils.ProxyPoolProxy{{
		ID:            "px-recovered",
		URL:           "http://127.0.0.1:1",
		Source:        "manual",
		Enabled:       true,
		Status:        "alive",
		LatencyMS:     1,
		LastCheckedAt: time.Now().Format(time.RFC3339),
		SuccessCount:  1,
	}}

	seed := NewProxyPoolHandler()
	seed.ConfigPath = configPath
	if err := seed.saveProxyPoolConfig(cfg); err != nil {
		t.Fatalf("seed proxy pool config: %v", err)
	}
	task := &proxyPoolTestTask{
		TaskID:         "proxy-test-restore",
		Status:         "running",
		Message:        "seeded running task",
		Total:          1,
		Enabled:        1,
		Processed:      1,
		Alive:          1,
		Dead:           0,
		Unknown:        0,
		TimeoutMS:      1000,
		Concurrency:    proxyPoolTestConcurrency,
		HealthcheckURL: "http://127.0.0.1",
		StartedAt:      time.Now().Add(-time.Second).Format(time.RFC3339),
		UpdatedAt:      time.Now().Format(time.RFC3339),
		Data:           cfg,
		Summary:        summarizeProxyPool(cfg),
		ProcessedIDs:   map[string]bool{"px-recovered": true},
	}
	if err := seed.saveProxyPoolTestTask(task); err != nil {
		t.Fatalf("seed proxy pool task: %v", err)
	}

	recovered := NewProxyPoolHandler()
	recovered.ConfigPath = configPath
	recovered.ensureProxyPoolTestTaskRecovered()

	var snapshot *proxyPoolTestTask
	for attempt := 0; attempt < 50; attempt++ {
		snapshot = recovered.proxyPoolTestTaskSnapshot("proxy-test-restore")
		if snapshot != nil && snapshot.Status == "completed" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if snapshot == nil {
		t.Fatal("expected recovered task snapshot")
	}
	if snapshot.Status != "completed" {
		t.Fatalf("status = %q, want completed", snapshot.Status)
	}
	if snapshot.Processed != 1 || snapshot.Enabled != 1 || snapshot.Alive != 1 {
		t.Fatalf("unexpected recovered progress: processed=%d enabled=%d alive=%d", snapshot.Processed, snapshot.Enabled, snapshot.Alive)
	}
}

func TestMergeProxyPoolTestResultsPersistsVerifiedEgressEvidence(t *testing.T) {
	handler := NewProxyPoolHandler()
	handler.ConfigPath = filepath.Join(t.TempDir(), "global-config.json")
	cfg := utils.DefaultProxyPoolConfig()
	cfg.Enabled = true
	cfg.Proxies = []utils.ProxyPoolProxy{{
		ID:      "px-egress",
		URL:     "http://127.0.0.1:8080",
		Source:  "manual",
		Enabled: true,
		Status:  "unknown",
	}}
	if err := handler.saveProxyPoolConfig(cfg); err != nil {
		t.Fatalf("seed proxy pool config: %v", err)
	}

	results := cloneProxyPoolConfig(cfg)
	results.Proxies[0].Status = "alive"
	results.Proxies[0].LastEgressIP = "203.0.113.8"
	results.Proxies[0].LastDirectIP = "198.51.100.10"

	merged, err := handler.mergeProxyPoolTestResults(results, map[string]bool{"px-egress": true})
	if err != nil {
		t.Fatalf("mergeProxyPoolTestResults: %v", err)
	}
	if got := merged.Proxies[0].LastEgressIP; got != "203.0.113.8" {
		t.Fatalf("last egress IP = %q", got)
	}
	if got := merged.Proxies[0].LastDirectIP; got != "198.51.100.10" {
		t.Fatalf("last direct IP = %q", got)
	}
}

func TestProxyURLFromPartsDefaultsToSocks5(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		protocol string
		host     string
		ip       string
		port     int
		want     string
	}{
		{name: "host port", host: "1.2.3.4", port: 1080, want: "socks5://1.2.3.4:1080"},
		{name: "host already has port", host: "1.2.3.4:1080", want: "socks5://1.2.3.4:1080"},
		{name: "explicit scheme", host: "socks4://1.2.3.4:1080", want: "socks4://1.2.3.4:1080"},
		{name: "protocol override", protocol: "http", ip: "1.2.3.4", port: 8080, want: "http://1.2.3.4:8080"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := proxyURLFromParts(tt.protocol, tt.host, tt.ip, tt.port, "socks5")
			if got != tt.want {
				t.Fatalf("proxyURLFromParts() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestProxyFetchHintStaysSilentWhenProxiesWereAdded(t *testing.T) {
	t.Parallel()

	stats := []proxySourceStat{{Source: "free", Status: "ok", Count: 12}}
	if hint := proxyFetchHint(stats, 5); hint != "" {
		t.Fatalf("proxyFetchHint() = %q, want empty when proxies were added", hint)
	}
}

func TestProxyFetchHintNamesUnreachableSources(t *testing.T) {
	t.Parallel()

	stats := []proxySourceStat{
		{Source: "free", Status: "failed", Message: "HTTP 502"},
		{Source: "free", Status: "failed", Message: "HTTP 429"},
	}
	hint := proxyFetchHint(stats, 0)
	if !strings.Contains(hint, "所有来源均请求失败") {
		t.Fatalf("proxyFetchHint() = %q, want it to report total source failure", hint)
	}
}

func TestProxyFetchHintCallsOutMissingAPIKeys(t *testing.T) {
	t.Parallel()

	stats := []proxySourceStat{
		{Source: "hunter", Status: "skipped", Message: "未配置 hunter 的 api_key"},
		{Source: "fofa", Status: "skipped", Message: "未配置 fofa 的 email / api_key"},
	}
	hint := proxyFetchHint(stats, 0)
	if !strings.Contains(hint, "API Key") {
		t.Fatalf("proxyFetchHint() = %q, want it to mention API Key", hint)
	}
	if !strings.Contains(hint, "fofa") || !strings.Contains(hint, "hunter") {
		t.Fatalf("proxyFetchHint() = %q, want it to name both skipped sources", hint)
	}
}

func TestProxyFetchHintReportsDuplicateOnlyResults(t *testing.T) {
	t.Parallel()

	stats := []proxySourceStat{{Source: "free", Status: "ok", Count: 100}}
	hint := proxyFetchHint(stats, 0)
	if !strings.Contains(hint, "均已存在") {
		t.Fatalf("proxyFetchHint() = %q, want it to report duplicates", hint)
	}
}

func TestFetchProxyCandidatesReportsUnknownSource(t *testing.T) {
	t.Parallel()

	candidates, stats := fetchProxyCandidates([]string{"not-a-real-source"}, 10, nil)
	if len(candidates) != 0 {
		t.Fatalf("got %d candidates, want 0", len(candidates))
	}
	if len(stats) != 1 {
		t.Fatalf("got %d stats, want 1", len(stats))
	}
	if stats[0].Status != "skipped" {
		t.Fatalf("status = %q, want %q", stats[0].Status, "skipped")
	}
	if stats[0].Source != "not-a-real-source" {
		t.Fatalf("source = %q, want %q", stats[0].Source, "not-a-real-source")
	}
}

func TestFetchProxyCandidatesSkipsSearchEngineWithoutAPIKey(t *testing.T) {
	t.Parallel()

	globalConfig := map[string]interface{}{
		"fofa":   map[string]interface{}{},
		"hunter": map[string]interface{}{},
		"quark":  map[string]interface{}{},
	}
	for _, source := range []string{"fofa", "hunter", "quake"} {
		candidates, stats := fetchProxyCandidates([]string{source}, 10, globalConfig)
		if len(candidates) != 0 {
			t.Fatalf("%s: got %d candidates, want 0 without api key", source, len(candidates))
		}
		if len(stats) != 1 || stats[0].Status != "skipped" {
			t.Fatalf("%s: stats = %#v, want a single skipped entry", source, stats)
		}
		if !strings.Contains(stats[0].Message, "api_key") {
			t.Fatalf("%s: message = %q, want it to mention api_key", source, stats[0].Message)
		}
	}
}

func TestProxyAddressIsUsableRejectsPlaceholdersAndInvalidIPs(t *testing.T) {
	t.Parallel()

	// 上游列表里真实存在的占位条目，以及提取正则（\d{1,3}）会放过的非法 IP。
	for _, bad := range []string{
		"http://0.0.0.0:80",
		"socks4://0.0.0.0:80",
		"http://0.1.2.3:8080",
		"http://255.255.255.255:80",
		"http://999.999.999.999:8080",
		"http://1.2.3.4:0",
		"http://1.2.3.4:70000",
		"http://not-an-ip:8080",
		"http://1.2.3.4",
	} {
		if proxyAddressIsUsable(bad) {
			t.Fatalf("proxyAddressIsUsable(%q) = true, want false", bad)
		}
	}

	for _, good := range []string{
		"http://203.0.113.81:3128",
		"socks4://203.0.113.58:8080",
		"socks5://203.0.113.99:8080",
		"http://8.8.8.8:53",
	} {
		if !proxyAddressIsUsable(good) {
			t.Fatalf("proxyAddressIsUsable(%q) = false, want true", good)
		}
	}
}

func TestExtractProxyURLsDropsPlaceholderEntries(t *testing.T) {
	t.Parallel()

	// 0.0.0.0:80 是 TheSpeedX 列表里的真实条目；排序后它还会排在最前面，
	// 所以必须在这一步就滤掉，否则它会成为候选里的第一条。
	input := strings.Join([]string{
		"0.0.0.0:80",
		"203.0.113.81:3128",
		"255.255.255.255:80",
	}, "\n")

	got := extractProxyURLs(input)
	if len(got) != 1 || got[0] != "http://203.0.113.81:3128" {
		t.Fatalf("got %#v, want only http://203.0.113.81:3128", got)
	}
}

func TestSampleProxiesBreaksLexicographicPrefixBias(t *testing.T) {
	t.Parallel()

	// extractProxyURLsWithDefaultScheme 会排序，直接按顺序截断会固定拿到字典序最小的一批。
	all := make([]string, 0, 1000)
	for i := 0; i < 1000; i++ {
		all = append(all, fmt.Sprintf("http://10.%d.%d.%d:8080", i/65536, (i/256)%256, i%256))
	}

	got := sampleProxies(all, 10)
	if len(got) != 10 {
		t.Fatalf("len = %d, want 10", len(got))
	}

	allowed := map[string]bool{}
	for _, item := range all {
		allowed[item] = true
	}
	for _, item := range got {
		if !allowed[item] {
			t.Fatalf("sample contains %q which is not in the input", item)
		}
	}

	// 取到「前 10 条」的概率是 1/C(1000,10)，可以认为不会偶然发生。
	sameAsPrefix := true
	for i, item := range got {
		if item != all[i] {
			sameAsPrefix = false
			break
		}
	}
	if sameAsPrefix {
		t.Fatalf("sample returned the lexicographic prefix %#v; sampling is not random", got)
	}
}

func TestSampleProxiesReturnsEverythingWhenUnderLimit(t *testing.T) {
	t.Parallel()

	all := []string{"http://1.1.1.1:80", "http://2.2.2.2:80"}
	got := sampleProxies(all, 10)
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2", len(got))
	}
	if sampleProxies(all, 0) != nil {
		t.Fatalf("limit 0 should yield nil")
	}
}

func TestPublicProxySourcesAreAllHTTPSAndUnique(t *testing.T) {
	t.Parallel()

	seen := map[string]bool{}
	for _, source := range publicProxySources {
		if !strings.HasPrefix(source.URL, "https://") {
			t.Fatalf("source %q should use https", source.URL)
		}
		if seen[source.URL] {
			t.Fatalf("duplicate source %q", source.URL)
		}
		seen[source.URL] = true
		switch source.DefaultScheme {
		case "http", "socks4", "socks5":
		default:
			t.Fatalf("source %q has unexpected default scheme %q", source.URL, source.DefaultScheme)
		}
	}
}
