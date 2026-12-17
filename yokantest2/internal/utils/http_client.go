package utils

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

// ProxyConfig 代理配置
type ProxyConfig struct {
	Enabled    bool             `json:"enabled"`
	HTTPProxy  string           `json:"http_proxy"`
	HTTPSProxy string           `json:"https_proxy"`
	Configured bool             `json:"-"`
	Pool       *ProxyPoolConfig `json:"-"`
}

// ProxyPoolConfig 是全局代理池的文件配置结构。
// 代理池复用现有 CreateManagedHTTPClient/Transport，让指纹、文件泄漏、子域名、
// ICP、第三方 API 等已经接入统一 HTTP 客户端的模块自动受益。
type ProxyPoolConfig struct {
	Enabled                 bool             `json:"enabled"`
	Strategy                string           `json:"strategy"`
	RotationIntervalSeconds int              `json:"rotation_interval_seconds"`
	HealthcheckURL          string           `json:"healthcheck_url"`
	TimeoutMS               int              `json:"timeout_ms"`
	ApplyTo                 map[string]bool  `json:"apply_to"`
	Proxies                 []ProxyPoolProxy `json:"proxies"`
	UpdatedAt               string           `json:"updated_at,omitempty"`
}

type ProxyPoolProxy struct {
	ID            string `json:"id"`
	URL           string `json:"url"`
	Source        string `json:"source"`
	Note          string `json:"note,omitempty"`
	Country       string `json:"country,omitempty"`
	Region        string `json:"region,omitempty"`
	City          string `json:"city,omitempty"`
	Enabled       bool   `json:"enabled"`
	Status        string `json:"status"` // unknown | alive | dead
	LatencyMS     int64  `json:"latency_ms,omitempty"`
	LastCheckedAt string `json:"last_checked_at,omitempty"`
	LastError     string `json:"last_error,omitempty"`
	LastEgressIP  string `json:"last_egress_ip,omitempty"`
	LastDirectIP  string `json:"last_direct_ip,omitempty"`
	FailCount     int    `json:"fail_count,omitempty"`
	SuccessCount  int    `json:"success_count,omitempty"`
}

type ProxyTrafficClass string

const (
	ManagedProxyTrafficClassHeader = "X-Yokan-Proxy-Traffic-Class"

	ProxyClassThirdPartyAPI    ProxyTrafficClass = "third_party_api"
	ProxyClassTargetProbe      ProxyTrafficClass = "target_probe"
	ProxyClassFingerprint      ProxyTrafficClass = "fingerprint"
	ProxyClassFileLeak         ProxyTrafficClass = "file_leak"
	ProxyClassSubdomain        ProxyTrafficClass = "subdomain"
	ProxyClassICP              ProxyTrafficClass = "icp"
	ProxyClassSiteScreenshot   ProxyTrafficClass = "site_screenshot"
	ProxyClassProbeSensitive   ProxyTrafficClass = "probe_sensitive"
	ProxyClassInternalLoopback ProxyTrafficClass = "internal_or_loopback"
	ProxyClassEnvCompatOnly    ProxyTrafficClass = "env_compat_only"
)

type ProxyDecisionSource string

const (
	ProxySourceNone         ProxyDecisionSource = "none"
	ProxySourceGlobalConfig ProxyDecisionSource = "global_config"
	ProxySourceEnvironment  ProxyDecisionSource = "environment"
)

type ProxyTestResult struct {
	Success        bool   `json:"success"`
	ProxyURL       string `json:"proxy_url"`
	NormalizedURL  string `json:"normalized_url,omitempty"`
	TestURL        string `json:"test_url"`
	StatusCode     int    `json:"status_code,omitempty"`
	LatencyMS      int64  `json:"latency_ms,omitempty"`
	CheckedAt      string `json:"checked_at"`
	Error          string `json:"error,omitempty"`
	ObservedIP     string `json:"observed_ip,omitempty"`
	DirectIP       string `json:"direct_ip,omitempty"`
	EgressVerified bool   `json:"egress_verified,omitempty"`
	EgressChanged  bool   `json:"egress_changed,omitempty"`
}

type ProxyDecision struct {
	TrafficClass ProxyTrafficClass
	Source       ProxyDecisionSource
	ProxyURL     string
	UseProxy     bool
}

type ManagedTransportOptions struct {
	TrafficClass     ProxyTrafficClass
	AllowEnvFallback bool
}

var (
	cachedProxy                  *ProxyConfig
	proxyMu                      sync.RWMutex
	proxyLastLoad                time.Time
	proxyCacheTTL                = 30 * time.Second // 缓存30秒，避免频繁读文件
	configFilePath               = "data/global-config.json"
	sharedTransport              *http.Transport
	transportMu                  sync.Mutex
	poolSelectorMu               sync.Mutex
	poolSelector                 = map[string]proxyPoolSelectorState{}
	defaultHTTPMu                sync.Mutex
	defaultInstalled             bool
	baselineDefaultHTTPTransport = http.DefaultTransport
	// 出口 IP 探测地址。顺序有意义：fetchEgressIP 按序尝试并在第一个成功处返回，
	// 所以可达性最好的地址要排在最前。api.ipify.org 在部分网络下直连会一直超时，
	// 排在首位会让每个代理都白等一整轮超时（实测浪费 8s/代理）。
	// 可用 YOKAN_PROXY_EGRESS_CHECK_URLS 覆盖（逗号或空白分隔）。
	proxyEgressCheckURLs = []string{
		"https://ifconfig.me/ip",
		"https://ipinfo.io/ip",
		"https://api.ipify.org",
		"http://api.ipify.org",
	}
	// 单个出口 IP 探测地址的最短响应预算，避免不可达地址吃掉全部预算。
	minEgressProbeTimeout = 2 * time.Second
	directEgressMu        sync.Mutex
	directEgressIP        string
	directEgressSignature string
	directEgressCheckedAt time.Time
	directEgressErr       string
	directEgressCacheTTL  = 5 * time.Minute
)

type proxyPoolSelectorState struct {
	signature    string
	index        int
	lastURL      string
	nextRotation time.Time
}

type proxyPoolCandidate struct {
	url       string
	status    string
	latencyMS int64
}

// LoadProxyConfig 从 global-config.json 读取代理配置（带缓存）
func LoadProxyConfig() *ProxyConfig {
	proxyMu.RLock()
	if cachedProxy != nil && time.Since(proxyLastLoad) < proxyCacheTTL {
		p := cachedProxy
		proxyMu.RUnlock()
		return p
	}
	proxyMu.RUnlock()

	proxyMu.Lock()
	defer proxyMu.Unlock()

	// 双重检查
	if cachedProxy != nil && time.Since(proxyLastLoad) < proxyCacheTTL {
		return cachedProxy
	}

	cfg := &ProxyConfig{}
	data, err := os.ReadFile(configFilePath)
	if err != nil {
		cachedProxy = cfg
		proxyLastLoad = time.Now()
		return cfg
	}

	var globalConfig map[string]interface{}
	if err := json.Unmarshal(data, &globalConfig); err != nil {
		cachedProxy = cfg
		proxyLastLoad = time.Now()
		return cfg
	}

	if proxyMap, ok := globalConfig["proxy"].(map[string]interface{}); ok {
		cfg.Configured = true
		if enabled, ok := proxyMap["enabled"].(bool); ok {
			cfg.Enabled = enabled
		}
		if hp, ok := proxyMap["http_proxy"].(string); ok {
			cfg.HTTPProxy = hp
		}
		if hsp, ok := proxyMap["https_proxy"].(string); ok {
			cfg.HTTPSProxy = hsp
		}
	}
	if poolMap, ok := globalConfig["proxy_pool"].(map[string]interface{}); ok {
		cfg.Configured = true
		cfg.Pool = normalizeProxyPoolConfig(decodeProxyPoolConfig(poolMap))
	}

	cachedProxy = cfg
	proxyLastLoad = time.Now()
	return cfg
}

// NormalizeProxyURL 标准化代理 URL，供 API 层在入库前做轻量校验。
func NormalizeProxyURL(raw string) (string, error) {
	return normalizeProxyURL(raw)
}

func normalizeProxyURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}

	parsed, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("代理URL格式错误: %v", err)
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("代理URL格式错误: %s", raw)
	}

	switch parsed.Scheme {
	case "http", "https", "socks5", "socks5h", "socks4":
		return rewriteLoopbackProxyURLForContainer(parsed).String(), nil
	default:
		return "", fmt.Errorf("不支持的代理协议: %s", parsed.Scheme)
	}
}

func rewriteLoopbackProxyURLForContainer(parsed *url.URL) *url.URL {
	if parsed == nil || !shouldRewriteLoopbackProxyForContainer() || !isLoopbackProxyHost(parsed.Hostname()) {
		return parsed
	}
	containerHost := strings.TrimSpace(os.Getenv("YOKAN_PROXY_CONTAINER_HOST"))
	if containerHost == "" {
		containerHost = "host.docker.internal"
	}

	rewritten := *parsed
	if port := parsed.Port(); port != "" {
		rewritten.Host = net.JoinHostPort(containerHost, port)
	} else {
		rewritten.Host = containerHost
	}
	return &rewritten
}

func shouldRewriteLoopbackProxyForContainer() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("YOKAN_PROXY_REWRITE_LOOPBACK"))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return runningInContainer()
}

func runningInContainer() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	data, err := os.ReadFile("/proc/1/cgroup")
	if err != nil {
		return false
	}
	cgroup := strings.ToLower(string(data))
	return strings.Contains(cgroup, "docker") ||
		strings.Contains(cgroup, "kubepods") ||
		strings.Contains(cgroup, "containerd")
}

func isLoopbackProxyHost(host string) bool {
	host = strings.Trim(strings.TrimSpace(strings.ToLower(host)), "[]")
	switch host {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func resolveConfiguredProxyURL(cfg *ProxyConfig) (string, bool, error) {
	if cfg == nil || !cfg.Configured {
		return "", false, nil
	}
	if !cfg.Enabled {
		return "", true, nil
	}

	httpProxy, err := normalizeProxyURL(cfg.HTTPProxy)
	if err != nil {
		return "", true, err
	}
	httpsProxy, err := normalizeProxyURL(cfg.HTTPSProxy)
	if err != nil {
		return "", true, err
	}

	switch {
	case httpProxy == "" && httpsProxy == "":
		return "", true, nil
	case httpProxy == "":
		return httpsProxy, true, nil
	case httpsProxy == "":
		return httpProxy, true, nil
	case httpProxy == httpsProxy:
		return httpProxy, true, nil
	default:
		return "", true, fmt.Errorf("全局代理配置冲突: http_proxy 与 https_proxy 不一致")
	}
}

func hasEnvironmentProxyConfigured() bool {
	for _, key := range []string{
		"HTTPS_PROXY", "https_proxy",
		"HTTP_PROXY", "http_proxy",
		"ALL_PROXY", "all_proxy",
	} {
		if strings.TrimSpace(os.Getenv(key)) != "" {
			return true
		}
	}
	return false
}

// ResolveManagedProxyDecision 统一解析当前请求类别应使用的代理来源。
func ResolveManagedProxyDecision(cfg *ProxyConfig, trafficClass ProxyTrafficClass, allowEnvFallback bool) (ProxyDecision, error) {
	decision := ProxyDecision{
		TrafficClass: trafficClass,
		Source:       ProxySourceNone,
	}

	switch trafficClass {
	case ProxyClassInternalLoopback, ProxyClassProbeSensitive:
		return decision, nil
	case "":
		trafficClass = ProxyClassThirdPartyAPI
		decision.TrafficClass = trafficClass
	}
	proxyURL, configured, err := resolveConfiguredProxyURLForTraffic(cfg, trafficClass)
	if err != nil {
		return decision, err
	}
	if configured {
		if proxyURL == "" {
			return decision, nil
		}
		decision.Source = ProxySourceGlobalConfig
		decision.ProxyURL = proxyURL
		decision.UseProxy = true
		return decision, nil
	}

	if allowEnvFallback && hasEnvironmentProxyConfigured() {
		decision.Source = ProxySourceEnvironment
		decision.UseProxy = true
		return decision, nil
	}

	return decision, nil
}

// CloneProxyConfig 返回一份可跨 goroutine / 进程载荷安全传递的代理配置副本。
func CloneProxyConfig(cfg *ProxyConfig) *ProxyConfig {
	if cfg == nil {
		return nil
	}
	cloned := &ProxyConfig{
		Enabled:    cfg.Enabled,
		HTTPProxy:  cfg.HTTPProxy,
		HTTPSProxy: cfg.HTTPSProxy,
		Configured: cfg.Configured,
	}
	if cfg.Pool != nil {
		cloned.Pool = cloneProxyPoolConfig(cfg.Pool)
	}
	return cloned
}

// ResetProxyCache 重置代理缓存（配置保存后调用）
func ResetProxyCache() {
	proxyMu.Lock()
	cachedProxy = nil
	proxyLastLoad = time.Time{}
	proxyMu.Unlock()

	transportMu.Lock()
	if sharedTransport != nil {
		sharedTransport.CloseIdleConnections()
		sharedTransport = nil
	}
	transportMu.Unlock()

	defaultHTTPMu.Lock()
	if defaultInstalled {
		installManagedHTTPDefaultsLocked()
	}
	defaultHTTPMu.Unlock()
}

func decodeProxyPoolConfig(poolMap map[string]interface{}) *ProxyPoolConfig {
	data, err := json.Marshal(poolMap)
	if err != nil {
		return defaultProxyPoolConfig()
	}
	var cfg ProxyPoolConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return defaultProxyPoolConfig()
	}
	return &cfg
}

func defaultProxyPoolConfig() *ProxyPoolConfig {
	return &ProxyPoolConfig{
		Enabled:                 false,
		Strategy:                "round_robin",
		RotationIntervalSeconds: 60,
		HealthcheckURL:          "https://www.baidu.com",
		TimeoutMS:               5000,
		ApplyTo: map[string]bool{
			"third_party_api": true,
			"target_probe":    true,
			"fingerprint":     true,
			"site_screenshot": true,
			"file_leak":       true,
			"subdomain":       true,
			"icp":             true,
		},
		Proxies: []ProxyPoolProxy{},
	}
}

// DefaultProxyPoolConfig 返回一份可安全修改的代理池默认配置。
func DefaultProxyPoolConfig() *ProxyPoolConfig {
	return normalizeProxyPoolConfig(defaultProxyPoolConfig())
}

// NormalizeProxyPoolConfig 归一化代理池配置，供 API 保存配置前复用。
func NormalizeProxyPoolConfig(cfg *ProxyPoolConfig) *ProxyPoolConfig {
	return normalizeProxyPoolConfig(cfg)
}

func normalizeProxyPoolConfig(cfg *ProxyPoolConfig) *ProxyPoolConfig {
	if cfg == nil {
		return defaultProxyPoolConfig()
	}
	defaults := defaultProxyPoolConfig()
	if strings.TrimSpace(cfg.Strategy) == "" {
		cfg.Strategy = defaults.Strategy
	}
	cfg.Strategy = strings.ToLower(strings.TrimSpace(cfg.Strategy))
	switch cfg.Strategy {
	case "round_robin", "random", "fastest":
	default:
		cfg.Strategy = "round_robin"
	}
	if cfg.RotationIntervalSeconds <= 0 {
		cfg.RotationIntervalSeconds = defaults.RotationIntervalSeconds
	}
	if cfg.RotationIntervalSeconds > 3600 {
		cfg.RotationIntervalSeconds = 3600
	}
	if strings.TrimSpace(cfg.HealthcheckURL) == "" {
		cfg.HealthcheckURL = defaults.HealthcheckURL
	}
	if cfg.TimeoutMS <= 0 {
		cfg.TimeoutMS = defaults.TimeoutMS
	}
	if cfg.TimeoutMS < 1000 {
		cfg.TimeoutMS = 1000
	}
	if cfg.TimeoutMS > 30000 {
		cfg.TimeoutMS = 30000
	}
	if cfg.ApplyTo == nil {
		cfg.ApplyTo = defaults.ApplyTo
	} else {
		for key, enabled := range defaults.ApplyTo {
			if _, exists := cfg.ApplyTo[key]; !exists {
				cfg.ApplyTo[key] = enabled
			}
		}
	}
	if cfg.Proxies == nil {
		cfg.Proxies = []ProxyPoolProxy{}
	}
	for i := range cfg.Proxies {
		cfg.Proxies[i].URL = strings.TrimSpace(cfg.Proxies[i].URL)
		cfg.Proxies[i].Source = strings.TrimSpace(cfg.Proxies[i].Source)
		if cfg.Proxies[i].Source == "" {
			cfg.Proxies[i].Source = "manual"
		}
		cfg.Proxies[i].Country = strings.TrimSpace(cfg.Proxies[i].Country)
		cfg.Proxies[i].Region = strings.TrimSpace(cfg.Proxies[i].Region)
		cfg.Proxies[i].City = strings.TrimSpace(cfg.Proxies[i].City)
		cfg.Proxies[i].Status = strings.ToLower(strings.TrimSpace(cfg.Proxies[i].Status))
		switch cfg.Proxies[i].Status {
		case "alive", "dead", "unknown":
		default:
			cfg.Proxies[i].Status = "unknown"
		}
		if cfg.Proxies[i].ID == "" {
			cfg.Proxies[i].ID = proxyIDFromURL(cfg.Proxies[i].URL)
		}
	}
	return cfg
}

func cloneProxyPoolConfig(cfg *ProxyPoolConfig) *ProxyPoolConfig {
	if cfg == nil {
		return nil
	}
	clone := *cfg
	if cfg.ApplyTo != nil {
		clone.ApplyTo = make(map[string]bool, len(cfg.ApplyTo))
		for k, v := range cfg.ApplyTo {
			clone.ApplyTo[k] = v
		}
	}
	if cfg.Proxies != nil {
		clone.Proxies = append([]ProxyPoolProxy(nil), cfg.Proxies...)
	}
	return &clone
}

func proxyIDFromURL(proxyURL string) string {
	proxyURL = strings.TrimSpace(proxyURL)
	if proxyURL == "" {
		return fmt.Sprintf("px-%d", time.Now().UnixNano())
	}
	sum := sha1.Sum([]byte(proxyURL))
	return "px-" + hex.EncodeToString(sum[:8])
}

func resolveConfiguredProxyURLForTraffic(cfg *ProxyConfig, trafficClass ProxyTrafficClass) (string, bool, error) {
	if cfg == nil || !cfg.Configured {
		return "", false, nil
	}
	if cfg.Pool != nil && cfg.Pool.Enabled && proxyPoolAppliesToTraffic(cfg.Pool, trafficClass) {
		proxyURL, ok, err := selectProxyFromPool(cfg.Pool, trafficClass)
		if err != nil {
			return "", true, err
		}
		if ok {
			return proxyURL, true, nil
		}
		return "", true, fmt.Errorf("代理池无可用代理：全局代理池已开启，但未配置可用于 %s 的代理；请关闭代理池全局开关，或到代理池管理中添加并启用可用代理", trafficClass)
	}
	return resolveConfiguredProxyURL(&ProxyConfig{
		Enabled:    cfg.Enabled,
		HTTPProxy:  cfg.HTTPProxy,
		HTTPSProxy: cfg.HTTPSProxy,
		Configured: cfg.Configured,
	})
}

func proxyPoolAppliesToTraffic(pool *ProxyPoolConfig, trafficClass ProxyTrafficClass) bool {
	if pool == nil || !pool.Enabled {
		return false
	}
	if len(pool.ApplyTo) == 0 {
		return true
	}

	// Exact module switches must win over broad compatibility buckets. The UI
	// exposes "指纹识别" and "ICP" as independent checkboxes, so a config like
	// {"target_probe": false, "fingerprint": true} must still proxy fingerprint
	// traffic instead of being short-circuited by the broad target_probe value.
	if enabled, exists := pool.ApplyTo[string(trafficClass)]; exists {
		return enabled
	}

	for _, key := range proxyPoolFallbackApplyToKeys(trafficClass) {
		if enabled, exists := pool.ApplyTo[key]; exists {
			return enabled
		}
	}
	return true
}

func proxyPoolFallbackApplyToKeys(trafficClass ProxyTrafficClass) []string {
	switch trafficClass {
	case ProxyClassThirdPartyAPI:
		return []string{string(ProxyClassSubdomain), string(ProxyClassICP)}
	case ProxyClassTargetProbe:
		return []string{string(ProxyClassFingerprint), string(ProxyClassFileLeak)}
	case ProxyClassSubdomain:
		return []string{string(ProxyClassThirdPartyAPI), string(ProxyClassTargetProbe)}
	case ProxyClassICP:
		return []string{string(ProxyClassThirdPartyAPI)}
	case ProxyClassSiteScreenshot:
		return []string{string(ProxyClassTargetProbe), string(ProxyClassFingerprint), string(ProxyClassFileLeak)}
	case ProxyClassFingerprint, ProxyClassFileLeak:
		return []string{string(ProxyClassTargetProbe)}
	default:
		return nil
	}
}

func selectProxyFromPool(pool *ProxyPoolConfig, trafficClass ProxyTrafficClass) (string, bool, error) {
	pool = normalizeProxyPoolConfig(pool)
	if !proxyPoolAppliesToTraffic(pool, trafficClass) {
		return "", false, nil
	}

	candidates := proxyPoolCandidates(pool)
	if len(candidates) == 0 {
		return "", false, nil
	}
	candidates = orderProxyPoolCandidates(pool, candidates)

	switch pool.Strategy {
	case "fastest":
		return candidates[0].url, true, nil
	case "random":
		idx := int(time.Now().UnixNano() % int64(len(candidates)))
		return candidates[idx].url, true, nil
	default:
		return selectRoundRobinProxy(pool, trafficClass, candidates), true, nil
	}
}

func proxyPoolCandidates(pool *ProxyPoolConfig) []proxyPoolCandidate {
	var alive []proxyPoolCandidate
	for _, item := range pool.Proxies {
		if !item.Enabled || strings.TrimSpace(item.URL) == "" {
			continue
		}
		normalized, err := normalizeProxyURL(item.URL)
		if err != nil || normalized == "" {
			continue
		}
		if !proxyPoolProxyHasVerifiedEgress(item) {
			continue
		}
		c := proxyPoolCandidate{url: normalized, status: item.Status, latencyMS: item.LatencyMS}
		if item.Status == "alive" {
			alive = append(alive, c)
		}
	}
	return alive
}

func orderProxyPoolCandidates(pool *ProxyPoolConfig, candidates []proxyPoolCandidate) []proxyPoolCandidate {
	candidates = append([]proxyPoolCandidate(nil), candidates...)
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].url < candidates[j].url
	})

	if pool != nil && pool.Strategy == "fastest" {
		sort.SliceStable(candidates, func(i, j int) bool {
			left := candidates[i].latencyMS
			right := candidates[j].latencyMS
			if left <= 0 {
				left = 1<<62 - 1
			}
			if right <= 0 {
				right = 1<<62 - 1
			}
			if left == right {
				return candidates[i].url < candidates[j].url
			}
			return left < right
		})
	}
	return candidates
}

// ResolveManagedProxyCandidateURLs returns the fail-closed upstream list for a
// proxy gateway or other code that needs to try multiple proxy-pool entries
// without ever falling back to a direct target dial.
func ResolveManagedProxyCandidateURLs(cfg *ProxyConfig, trafficClass ProxyTrafficClass) ([]string, ProxyDecision, error) {
	if trafficClass == "" {
		trafficClass = ProxyClassTargetProbe
	}
	if cfg == nil {
		cfg = LoadProxyConfig()
	}

	decision, err := ResolveManagedProxyDecision(cfg, trafficClass, false)
	if err != nil {
		return nil, decision, err
	}
	if !decision.UseProxy || strings.TrimSpace(decision.ProxyURL) == "" {
		return nil, decision, nil
	}

	urls := []string{strings.TrimSpace(decision.ProxyURL)}
	if cfg != nil && cfg.Pool != nil && cfg.Pool.Enabled && proxyPoolAppliesToTraffic(cfg.Pool, trafficClass) {
		pool := normalizeProxyPoolConfig(cfg.Pool)
		for _, c := range orderProxyPoolCandidates(pool, proxyPoolCandidates(pool)) {
			if c.url != urls[0] {
				urls = append(urls, c.url)
			}
		}
	}
	return urls, decision, nil
}

func proxyPoolProxyHasVerifiedEgress(item ProxyPoolProxy) bool {
	if item.Status != "alive" {
		return false
	}
	egressIP := strings.TrimSpace(item.LastEgressIP)
	directIP := strings.TrimSpace(item.LastDirectIP)
	if egressIP == "" || directIP == "" {
		return false
	}
	return egressIP != directIP
}

func selectRoundRobinProxy(pool *ProxyPoolConfig, trafficClass ProxyTrafficClass, candidates []proxyPoolCandidate) string {
	if len(candidates) == 0 {
		return ""
	}

	urls := make([]string, 0, len(candidates))
	for _, c := range candidates {
		urls = append(urls, c.url)
	}
	signature := strings.Join(urls, "|")
	key := string(trafficClass)
	interval := time.Duration(pool.RotationIntervalSeconds) * time.Second
	now := time.Now()

	poolSelectorMu.Lock()
	defer poolSelectorMu.Unlock()

	state := poolSelector[key]
	if state.signature != signature {
		state = proxyPoolSelectorState{signature: signature}
	}
	if state.lastURL != "" && now.Before(state.nextRotation) {
		for _, c := range candidates {
			if c.url == state.lastURL {
				poolSelector[key] = state
				return state.lastURL
			}
		}
	}
	if state.index < 0 || state.index >= len(candidates) {
		state.index = 0
	}
	selected := candidates[state.index].url
	state.index = (state.index + 1) % len(candidates)
	state.lastURL = selected
	state.nextRotation = now.Add(interval)
	poolSelector[key] = state
	return selected
}

// isSocksProxy 判断代理URL是否为SOCKS代理
func isSocksProxy(proxyStr string) bool {
	return strings.HasPrefix(proxyStr, "socks5://") ||
		strings.HasPrefix(proxyStr, "socks5h://") ||
		strings.HasPrefix(proxyStr, "socks4://")
}

// createSocksDialer 创建SOCKS5拨号器
func createSocksDialer(proxyStr string) (proxy.Dialer, error) {
	parsed, err := url.Parse(proxyStr)
	if err != nil {
		return nil, fmt.Errorf("SOCKS代理URL解析失败: %v", err)
	}
	var auth *proxy.Auth
	if parsed.User != nil {
		auth = &proxy.Auth{User: parsed.User.Username()}
		if p, ok := parsed.User.Password(); ok {
			auth.Password = p
		}
	}
	dialer, err := proxy.SOCKS5("tcp", parsed.Host, auth, proxy.Direct)
	if err != nil {
		return nil, fmt.Errorf("创建SOCKS5拨号器失败: %v", err)
	}
	return dialer, nil
}

func cloneTransport(base *http.Transport) *http.Transport {
	if base != nil {
		return base.Clone()
	}
	// Do not clone http.DefaultTransport here: InstallManagedHTTPDefaults replaces
	// it with a managed transport, and cloning that would leak a previous proxy
	// decision (especially SOCKS DialContext) into newly managed clients.
	if defaultTransport, ok := baselineDefaultHTTPTransport.(*http.Transport); ok {
		return defaultTransport.Clone()
	}
	return &http.Transport{}
}

func applyProxyDecisionToTransport(base *http.Transport, decision ProxyDecision) (*http.Transport, error) {
	transport := cloneTransport(base)

	// 默认清空 Proxy，避免 http.DefaultTransport 把环境代理偷偷带进来。
	transport.Proxy = nil

	switch decision.Source {
	case ProxySourceNone:
		return transport, nil
	case ProxySourceEnvironment:
		transport.Proxy = http.ProxyFromEnvironment
		return transport, nil
	case ProxySourceGlobalConfig:
		if isSocksProxy(decision.ProxyURL) {
			dialer, err := createSocksDialer(decision.ProxyURL)
			if err != nil {
				return nil, err
			}
			transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if shouldBypassManagedProxyForAddress(addr) {
					var direct net.Dialer
					return direct.DialContext(ctx, network, addr)
				}
				return dialer.Dial(network, addr)
			}
			return transport, nil
		}

		parsed, err := url.Parse(decision.ProxyURL)
		if err != nil {
			return nil, fmt.Errorf("代理URL格式错误: %v", err)
		}
		isGateway := isManagedHTTPGatewayURL(parsed)
		if isGateway {
			if transport.ProxyConnectHeader == nil {
				transport.ProxyConnectHeader = make(http.Header)
			}
			transport.ProxyConnectHeader.Set(ManagedProxyTrafficClassHeader, string(decision.TrafficClass))
		}
		transport.Proxy = func(req *http.Request) (*url.URL, error) {
			if req != nil && req.URL != nil && shouldBypassManagedProxyForAddress(req.URL.Host) {
				return nil, nil
			}
			if isGateway && req != nil {
				if req.Header == nil {
					req.Header = make(http.Header)
				}
				// HTTP 明文代理请求不会使用 ProxyConnectHeader，因此同时
				// 在 absolute-form 请求上携带分类；本地网关会在转发前移除。
				req.Header.Set(ManagedProxyTrafficClassHeader, string(decision.TrafficClass))
			}
			return parsed, nil
		}
		return transport, nil
	default:
		return nil, fmt.Errorf("未知代理来源: %s", decision.Source)
	}
}

func isManagedHTTPGatewayURL(candidate *url.URL) bool {
	if candidate == nil || !envTruthy(os.Getenv("YOKAN_PROXY_GATEWAY_ENV_ENABLED")) {
		return false
	}
	gateway, err := url.Parse(strings.TrimSpace(ManagedProxyGatewayHTTPURL()))
	if err != nil || gateway == nil {
		return false
	}
	return strings.EqualFold(candidate.Scheme, gateway.Scheme) &&
		strings.EqualFold(candidate.Host, gateway.Host)
}

func shouldBypassManagedProxyForAddress(addr string) bool {
	host := addr
	if parsedHost, _, err := net.SplitHostPort(addr); err == nil {
		host = parsedHost
	}
	host = strings.Trim(strings.TrimSpace(strings.ToLower(host)), "[]")
	if host == "" {
		return false
	}
	if isLoopbackProxyHost(host) {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	switch host {
	case "yokan-backend", "yokan-worker", "postgres", "redis", "host.docker.internal":
		return true
	}
	return false
}

// CreateManagedHTTPTransport 在保留调用方 transport profile 的前提下注入统一代理策略。
func CreateManagedHTTPTransport(base *http.Transport, options ManagedTransportOptions) (*http.Transport, error) {
	return CreateManagedHTTPTransportWithConfig(nil, base, options)
}

// CreateManagedHTTPTransportWithConfig 在保留调用方 transport profile 的前提下，使用指定代理配置注入统一代理策略。
// cfg 为 nil 时读取全局配置；非 nil 时用于异步 Worker 等跨进程场景，避免 Worker 读取到自己的旧配置文件。
func CreateManagedHTTPTransportWithConfig(cfg *ProxyConfig, base *http.Transport, options ManagedTransportOptions) (*http.Transport, error) {
	if options.TrafficClass == "" {
		options.TrafficClass = ProxyClassThirdPartyAPI
	}
	if cfg == nil {
		cfg = LoadProxyConfig()
	}

	decision, err := ResolveManagedProxyDecision(cfg, options.TrafficClass, options.AllowEnvFallback)
	if err != nil {
		transport := cloneTransport(base)
		transport.Proxy = func(*http.Request) (*url.URL, error) {
			return nil, err
		}
		// 部分历史调用点只在 err == nil 时接收返回值；这里同步写回原始
		// base transport，避免代理池配置错误时这些调用点继续静默直连。
		if base != nil {
			base.Proxy = transport.Proxy
		}
		return transport, err
	}
	decision = ApplyManagedProxyGatewayDecision(decision)
	logManagedProxyDecision(decision)
	return applyProxyDecisionToTransport(base, decision)
}

// ApplyManagedProxyGatewayDecision rewrites a resolved managed proxy decision to
// the fixed local gateway endpoint when方案A is enabled. It is intentionally kept
// separate from ResolveManagedProxyDecision so the gateway itself can still ask
// for the real upstream proxy-pool candidates without recursing into itself.
func ApplyManagedProxyGatewayDecision(decision ProxyDecision) ProxyDecision {
	if !decision.UseProxy || decision.Source != ProxySourceGlobalConfig {
		return decision
	}
	switch decision.TrafficClass {
	case ProxyClassInternalLoopback, ProxyClassProbeSensitive, ProxyClassEnvCompatOnly:
		return decision
	}
	if !envTruthy(os.Getenv("YOKAN_PROXY_GATEWAY_ENV_ENABLED")) {
		return decision
	}
	gatewayURL := strings.TrimSpace(ManagedProxyGatewayHTTPURL())
	if gatewayURL == "" {
		return decision
	}
	decision.ProxyURL = gatewayURL
	return decision
}

func logManagedProxyDecision(decision ProxyDecision) {
	switch decision.Source {
	case ProxySourceGlobalConfig:
		fmt.Printf("🌐 [ProxyPool] traffic=%s proxy=%s\n", decision.TrafficClass, redactProxyURL(decision.ProxyURL))
	case ProxySourceEnvironment:
		fmt.Printf("🌐 [ProxyPool] traffic=%s proxy=environment\n", decision.TrafficClass)
	}
}

func redactProxyURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed == nil || parsed.User == nil {
		return raw
	}
	redacted := *parsed
	if parsed.User.Username() != "" {
		redacted.User = url.UserPassword(parsed.User.Username(), "****")
	} else {
		redacted.User = nil
	}
	return redacted.String()
}

// RedactProxyURL removes proxy credentials for logs/UI snippets.
func RedactProxyURL(raw string) string {
	return redactProxyURL(raw)
}

// ResolveManagedBrowserProxyServer returns a Chrome/Chromium-compatible
// --proxy-server value for non-net/http browser engines such as chromedp.
// It intentionally reuses the same proxy decision as managed HTTP clients so
// browser-driven page loads do not bypass the global proxy pool.
func ResolveManagedBrowserProxyServer(cfg *ProxyConfig, trafficClass ProxyTrafficClass) (string, ProxyDecision, error) {
	if trafficClass == "" {
		trafficClass = ProxyClassTargetProbe
	}
	if cfg == nil {
		cfg = LoadProxyConfig()
	}

	decision, err := ResolveManagedProxyDecision(cfg, trafficClass, false)
	if err != nil {
		return "", decision, err
	}
	if !decision.UseProxy || strings.TrimSpace(decision.ProxyURL) == "" {
		return "", decision, nil
	}

	proxyURL := strings.TrimSpace(decision.ProxyURL)
	useGatewayProxy := false
	if gatewayURL, ok := ManagedProxyGatewaySocksURL(); ok {
		proxyURL = gatewayURL
		decision.ProxyURL = gatewayURL
		useGatewayProxy = true
	}
	server, err := browserProxyServerFromURL(proxyURL, !useGatewayProxy)
	if err != nil {
		return "", decision, err
	}
	fmt.Printf("🌐 [ProxyPool] traffic=%s proxy=%s\n", decision.TrafficClass, redactProxyURL(server))
	return server, decision, nil
}

// ResolveManagedProxyEnvironment returns standard proxy environment variables
// for subprocesses that cannot consume an http.Transport directly.
func ResolveManagedProxyEnvironment(cfg *ProxyConfig, trafficClass ProxyTrafficClass) ([]string, ProxyDecision, error) {
	if trafficClass == "" {
		trafficClass = ProxyClassThirdPartyAPI
	}
	if cfg == nil {
		cfg = LoadProxyConfig()
	}
	decision, err := ResolveManagedProxyDecision(cfg, trafficClass, false)
	if err != nil {
		return nil, decision, err
	}
	if !decision.UseProxy || strings.TrimSpace(decision.ProxyURL) == "" {
		return nil, decision, nil
	}
	proxyURL := strings.TrimSpace(decision.ProxyURL)
	httpProxyURL := proxyURL
	if gatewayURL, ok := ManagedProxyGatewaySocksURL(); ok {
		proxyURL = gatewayURL
		httpProxyURL = ManagedProxyGatewayHTTPURL()
		decision.ProxyURL = gatewayURL
	}
	noProxy := "127.0.0.1,localhost,::1,yokan-backend,yokan-worker,postgres,redis,host.docker.internal"
	return []string{
		"HTTP_PROXY=" + httpProxyURL,
		"HTTPS_PROXY=" + httpProxyURL,
		"ALL_PROXY=" + proxyURL,
		"http_proxy=" + httpProxyURL,
		"https_proxy=" + httpProxyURL,
		"all_proxy=" + proxyURL,
		"NO_PROXY=" + noProxy,
		"no_proxy=" + noProxy,
	}, decision, nil
}

// ManagedProxyGatewaySocksURL returns the local proxy-pool gateway URL used by
// subprocesses/browser engines when YOKAN_PROXY_GATEWAY_ENV_ENABLED is enabled.
// The gateway itself still selects upstream proxies from proxy_pool and never
// falls back to a direct target connection.
func ManagedProxyGatewaySocksURL() (string, bool) {
	if !envTruthy(os.Getenv("YOKAN_PROXY_GATEWAY_ENV_ENABLED")) {
		return "", false
	}
	raw := strings.TrimSpace(os.Getenv("YOKAN_PROXY_GATEWAY_SOCKS_URL"))
	if raw == "" {
		raw = "socks5h://127.0.0.1:10808"
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed == nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", false
	}
	switch strings.ToLower(parsed.Scheme) {
	case "socks5", "socks5h", "socks4":
	default:
		return "", false
	}
	return parsed.String(), true
}

func ManagedProxyGatewayHTTPURL() string {
	raw := strings.TrimSpace(os.Getenv("YOKAN_PROXY_GATEWAY_HTTP_URL"))
	if raw == "" {
		raw = "http://127.0.0.1:18080"
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed == nil || parsed.Scheme == "" || parsed.Host == "" {
		return raw
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
		return parsed.String()
	default:
		return raw
	}
}

func envTruthy(raw string) bool {
	switch strings.TrimSpace(strings.ToLower(raw)) {
	case "1", "true", "yes", "on", "enabled":
		return true
	default:
		return false
	}
}

// ManagedTCPDialOptions describes a raw TCP target connection that should honor
// the same managed proxy / proxy-pool policy as HTTP and browser probes.
type ManagedTCPDialOptions struct {
	TrafficClass ProxyTrafficClass
	Module       string
	Timeout      time.Duration
}

// ManagedTCPDialDecision exposes whether a target TCP dial will go through a
// managed proxy path. Callers use this to disable unsupported UDP/ICMP helpers
// instead of failing an otherwise proxy-safe TCP scan.
type ManagedTCPDialDecision struct {
	ProxyDecision ProxyDecision
	UseProxy      bool
	ProxyURL      string
}

// ManagedTCPDialer is a fail-closed TCP dialer for modules that cannot use
// net/http but can safely tunnel a TCP connect through HTTP CONNECT or SOCKS.
type ManagedTCPDialer struct {
	timeout  time.Duration
	proxyURL string
	decision ManagedTCPDialDecision
}

type bufferedReadConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedReadConn) Read(p []byte) (int, error) {
	if c != nil && c.reader != nil {
		return c.reader.Read(p)
	}
	return c.Conn.Read(p)
}

// NewManagedTCPDialer resolves a proxy-aware TCP dialer. When a managed proxy
// applies, DialContext tunnels through the selected proxy/gateway and never
// falls back to a direct target connection. When no proxy applies, it preserves
// the historical direct TCP behavior.
func NewManagedTCPDialer(cfg *ProxyConfig, options ManagedTCPDialOptions) (*ManagedTCPDialer, ManagedTCPDialDecision, error) {
	if options.TrafficClass == "" {
		options.TrafficClass = ProxyClassTargetProbe
	}
	if options.Timeout <= 0 {
		options.Timeout = 3 * time.Second
	}
	if cfg == nil {
		cfg = LoadProxyConfig()
	}

	decision, err := ResolveManagedProxyDecision(cfg, options.TrafficClass, false)
	if err != nil {
		return nil, ManagedTCPDialDecision{ProxyDecision: decision}, err
	}
	managedDecision := ManagedTCPDialDecision{ProxyDecision: decision}
	if !decision.UseProxy {
		return &ManagedTCPDialer{timeout: options.Timeout, decision: managedDecision}, managedDecision, nil
	}

	proxyURL := strings.TrimSpace(decision.ProxyURL)
	if gatewayURL, ok := ManagedProxyGatewaySocksURL(); ok {
		proxyURL = gatewayURL
		decision.ProxyURL = gatewayURL
	} else if envTruthy(os.Getenv("YOKAN_PROXY_GATEWAY_ENV_ENABLED")) {
		if gatewayURL := strings.TrimSpace(ManagedProxyGatewayHTTPURL()); gatewayURL != "" {
			proxyURL = gatewayURL
			decision.ProxyURL = gatewayURL
		}
	}
	if proxyURL == "" {
		module := strings.TrimSpace(options.Module)
		if module == "" {
			module = "当前模块"
		}
		return nil, managedDecision, fmt.Errorf("%s 需要通过代理池建立 TCP 连接，但代理池未返回可用代理，已阻止直连以避免暴露真实IP", module)
	}
	managedDecision = ManagedTCPDialDecision{
		ProxyDecision: decision,
		UseProxy:      true,
		ProxyURL:      proxyURL,
	}
	logManagedProxyDecision(decision)
	return &ManagedTCPDialer{timeout: options.Timeout, proxyURL: proxyURL, decision: managedDecision}, managedDecision, nil
}

func (d *ManagedTCPDialer) Decision() ManagedTCPDialDecision {
	if d == nil {
		return ManagedTCPDialDecision{}
	}
	return d.decision
}

func (d *ManagedTCPDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	timeout := 3 * time.Second
	if d != nil && d.timeout > 0 {
		timeout = d.timeout
	}
	direct := net.Dialer{Timeout: timeout}
	if d == nil || !d.decision.UseProxy || strings.TrimSpace(d.proxyURL) == "" || shouldBypassManagedProxyForAddress(addr) {
		return direct.DialContext(ctx, network, addr)
	}
	switch strings.ToLower(network) {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("代理池模式下仅支持 TCP CONNECT，已阻止 %s 直连: %s", network, addr)
	}
	return DialTCPViaProxy(ctx, d.proxyURL, addr, timeout)
}

// DialTCPViaProxy opens target through a single HTTP/HTTPS CONNECT or SOCKS
// upstream. It is exported so raw TCP modules and tests can share the same
// fail-closed tunnel implementation.
func DialTCPViaProxy(ctx context.Context, proxyURL, target string, timeout time.Duration) (net.Conn, error) {
	u, err := url.Parse(strings.TrimSpace(proxyURL))
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return dialTCPViaHTTPProxy(ctx, u, target, timeout)
	case "socks5", "socks5h":
		return dialTCPViaSOCKS5Proxy(ctx, u, target, timeout)
	case "socks4":
		return dialTCPViaSOCKS4Proxy(ctx, u, target, timeout)
	default:
		return nil, fmt.Errorf("不支持的TCP代理协议: %s", u.Scheme)
	}
}

func dialTCPViaHTTPProxy(ctx context.Context, u *url.URL, target string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	_ = conn.SetDeadline(deadline)
	if strings.EqualFold(u.Scheme, "https") {
		host := u.Hostname()
		conn = tls.Client(conn, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
		_ = conn.SetDeadline(deadline)
	}
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "http", Host: target},
		Host:   target,
		Header: make(http.Header),
	}
	req.Header.Set("Host", target)
	req.Header.Set("Proxy-Connection", "Keep-Alive")
	if auth := proxyAuthorizationHeader(u); auth != "" {
		req.Header.Set("Proxy-Authorization", auth)
	}
	if err := req.Write(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("HTTP代理CONNECT返回 %s", resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	return &bufferedReadConn{Conn: conn, reader: reader}, nil
}

func dialTCPViaSOCKS5Proxy(ctx context.Context, u *url.URL, target string, timeout time.Duration) (net.Conn, error) {
	host, port, err := splitManagedTCPTarget(target)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	authUser, authPass, hasAuth := proxyURLCredentials(u)
	methods := []byte{0x00}
	if hasAuth {
		methods = []byte{0x00, 0x02}
	}
	if _, err := conn.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if reply[0] != 0x05 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5版本错误")
	}
	if reply[1] == 0x02 {
		if err := socks5UsernamePasswordAuth(conn, authUser, authPass); err != nil {
			_ = conn.Close()
			return nil, err
		}
	} else if reply[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5认证方法不可用: 0x%02x", reply[1])
	}
	req, err := socks5TCPConnectRequest(host, port)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if head[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5连接失败: 0x%02x", head[1])
	}
	if err := discardSOCKS5ResponseAddr(conn, head[3]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func dialTCPViaSOCKS4Proxy(ctx context.Context, u *url.URL, target string, timeout time.Duration) (net.Conn, error) {
	host, port, err := splitManagedTCPTarget(target)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	user, _, _ := proxyURLCredentials(u)
	ip := net.ParseIP(host).To4()
	use4a := false
	if ip == nil {
		ip = net.IPv4(0, 0, 0, 1)
		use4a = true
	}
	buf := []byte{0x04, 0x01, byte(port >> 8), byte(port)}
	buf = append(buf, ip...)
	buf = append(buf, []byte(user)...)
	buf = append(buf, 0x00)
	if use4a {
		buf = append(buf, []byte(host)...)
		buf = append(buf, 0x00)
	}
	if _, err := conn.Write(buf); err != nil {
		_ = conn.Close()
		return nil, err
	}
	resp := make([]byte, 8)
	if _, err := io.ReadFull(conn, resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp[1] != 0x5a {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS4连接失败: 0x%02x", resp[1])
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func splitManagedTCPTarget(target string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("目标端口无效: %s", target)
	}
	return host, port, nil
}

func socks5TCPConnectRequest(host string, port int) ([]byte, error) {
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("SOCKS5域名过长")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	req = append(req, byte(port>>8), byte(port))
	return req, nil
}

func socks5UsernamePasswordAuth(conn net.Conn, user, pass string) error {
	if len(user) > 255 || len(pass) > 255 {
		return fmt.Errorf("SOCKS5认证信息过长")
	}
	payload := []byte{0x01, byte(len(user))}
	payload = append(payload, []byte(user)...)
	payload = append(payload, byte(len(pass)))
	payload = append(payload, []byte(pass)...)
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return err
	}
	if resp[1] != 0x00 {
		return fmt.Errorf("SOCKS5用户名密码认证失败")
	}
	return nil
}

func discardSOCKS5ResponseAddr(r io.Reader, atyp byte) error {
	switch atyp {
	case 0x01:
		_, err := io.CopyN(io.Discard, r, 4+2)
		return err
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return err
		}
		_, err := io.CopyN(io.Discard, r, int64(l[0])+2)
		return err
	case 0x04:
		_, err := io.CopyN(io.Discard, r, 16+2)
		return err
	default:
		return fmt.Errorf("不支持的SOCKS5响应地址类型: 0x%02x", atyp)
	}
}

func proxyURLCredentials(u *url.URL) (string, string, bool) {
	if u == nil || u.User == nil {
		return "", "", false
	}
	user := u.User.Username()
	pass, _ := u.User.Password()
	return user, pass, user != "" || pass != ""
}

func proxyAuthorizationHeader(u *url.URL) string {
	user, pass, ok := proxyURLCredentials(u)
	if !ok {
		return ""
	}
	raw := user + ":" + pass
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(raw))
}

// EnsureRawDirectDialAllowed prevents raw TCP/UDP/ICMP modules from silently
// bypassing an enabled managed proxy. Those protocols must either implement a
// proxy-aware dialer or stop before opening a direct socket.
func EnsureRawDirectDialAllowed(cfg *ProxyConfig, trafficClass ProxyTrafficClass, module string) error {
	if trafficClass == "" {
		trafficClass = ProxyClassTargetProbe
	}
	if cfg == nil {
		cfg = LoadProxyConfig()
	}
	decision, err := ResolveManagedProxyDecision(cfg, trafficClass, false)
	if err != nil {
		return err
	}
	if !decision.UseProxy {
		return nil
	}
	module = strings.TrimSpace(module)
	if module == "" {
		module = "当前模块"
	}
	return fmt.Errorf("%s 使用裸 TCP/UDP/ICMP，暂不能通过所选代理池代理，已阻止直连以避免暴露真实IP", module)
}

// MergeEnvironment applies environment overrides without leaving duplicate
// proxy keys whose first/last-value behavior differs across subprocesses.
func MergeEnvironment(base, overrides []string) []string {
	if len(overrides) == 0 {
		return append([]string(nil), base...)
	}
	overrideKeys := make(map[string]struct{}, len(overrides))
	for _, item := range overrides {
		if key, _, ok := strings.Cut(item, "="); ok {
			overrideKeys[key] = struct{}{}
		}
	}
	merged := make([]string, 0, len(base)+len(overrides))
	for _, item := range base {
		key, _, ok := strings.Cut(item, "=")
		if ok {
			if _, replaced := overrideKeys[key]; replaced {
				continue
			}
		}
		merged = append(merged, item)
	}
	return append(merged, overrides...)
}

func browserProxyServerFromURL(raw string, allowLoopbackRewrite bool) (string, error) {
	normalized := strings.TrimSpace(raw)
	if allowLoopbackRewrite {
		var err error
		normalized, err = normalizeProxyURL(raw)
		if err != nil {
			return "", err
		}
	}
	parsed, err := url.Parse(normalized)
	if err != nil {
		return "", fmt.Errorf("代理URL格式错误: %v", err)
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		return "", fmt.Errorf("代理URL格式错误: %s", raw)
	}
	if parsed.User != nil {
		return "", fmt.Errorf("浏览器代理暂不支持带认证信息的代理: %s", redactProxyURL(normalized))
	}

	scheme := strings.ToLower(parsed.Scheme)
	switch scheme {
	case "http", "https", "socks4", "socks5":
	case "socks5h":
		// Chromium accepts socks5://. DNS is still resolved through the proxy
		// for SOCKS5 browser traffic, so keep pool compatibility with socks5h.
		scheme = "socks5"
	default:
		return "", fmt.Errorf("浏览器代理不支持的协议: %s", parsed.Scheme)
	}
	return scheme + "://" + parsed.Host, nil
}

// CreateManagedHTTPClient 创建带统一代理策略的 HTTP 客户端。
func CreateManagedHTTPClient(timeout time.Duration, options ManagedTransportOptions) (*http.Client, error) {
	return CreateManagedHTTPClientWithConfig(timeout, nil, options)
}

// CreateManagedHTTPClientWithConfig 创建带统一代理策略的 HTTP 客户端，可显式传入代理配置快照。
func CreateManagedHTTPClientWithConfig(timeout time.Duration, cfg *ProxyConfig, options ManagedTransportOptions) (*http.Client, error) {
	transport, err := CreateManagedHTTPTransportWithConfig(cfg, nil, options)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}, nil
}

type failingRoundTripper struct {
	err error
}

func (t failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	if t.err != nil {
		return nil, t.err
	}
	return nil, fmt.Errorf("HTTP client disabled")
}

// NewFailingHTTPClient returns a client that never silently falls back to a
// direct connection. Use it when a managed proxy client cannot be created
// because the global proxy/pool configuration is invalid.
func NewFailingHTTPClient(timeout time.Duration, err error) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: failingRoundTripper{err: err},
	}
}

// InstallManagedHTTPDefaults makes http.DefaultClient and nil-Transport
// http.Client instances honor Yokan's global proxy policy. Explicit managed
// clients remain preferred so call sites can declare the correct traffic class.
func InstallManagedHTTPDefaults() {
	defaultHTTPMu.Lock()
	defer defaultHTTPMu.Unlock()
	defaultInstalled = true
	installManagedHTTPDefaultsLocked()
}

func installManagedHTTPDefaultsLocked() {
	transport := CreateHTTPTransport()
	http.DefaultTransport = transport
	http.DefaultClient = &http.Client{Transport: transport}
}

// getProxyFunc 根据代理配置返回 Transport.Proxy 函数（仅HTTP/HTTPS代理）
func getProxyFunc(cfg *ProxyConfig) func(*http.Request) (*url.URL, error) {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	// SOCKS代理不通过Proxy字段，而是通过DialContext
	if isSocksProxy(cfg.HTTPProxy) {
		return nil
	}
	return func(req *http.Request) (*url.URL, error) {
		// 统一使用 http_proxy,不再区分HTTP和HTTPS
		proxyStr := cfg.HTTPProxy
		if proxyStr == "" {
			return nil, nil
		}
		return url.Parse(proxyStr)
	}
}

// getSocksDialContext 如果配置了SOCKS代理，返回DialContext函数
func getSocksDialContext(cfg *ProxyConfig) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	// 统一使用 http_proxy,不再区分
	socksURL := ""
	if isSocksProxy(cfg.HTTPProxy) {
		socksURL = cfg.HTTPProxy
	}
	if socksURL == "" {
		return nil
	}
	dialer, err := createSocksDialer(socksURL)
	if err != nil {
		fmt.Printf("⚠️ SOCKS代理创建失败: %v\n", err)
		return nil
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialer.Dial(network, addr)
	}
}

// CreateHTTPClient 创建带全局代理的 HTTP 客户端（支持HTTP/HTTPS/SOCKS5）
func CreateHTTPClient(timeout time.Duration) *http.Client {
	transportMu.Lock()
	if sharedTransport == nil {
		sharedTransport = CreateHTTPTransport()
	}
	transport := sharedTransport
	transportMu.Unlock()
	return &http.Client{Timeout: timeout, Transport: transport}
}

// CreateHTTPTransport 创建带全局代理的 Transport（支持HTTP/HTTPS/SOCKS5）
func CreateHTTPTransport() *http.Transport {
	baseTransport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	transport, err := CreateManagedHTTPTransport(baseTransport, ManagedTransportOptions{
		TrafficClass: ProxyClassThirdPartyAPI,
	})
	if err != nil {
		fmt.Printf("⚠️ 全局代理配置无效，HTTP客户端请求将失败（不会自动直连）: %v\n", err)
		baseTransport.Proxy = func(*http.Request) (*url.URL, error) {
			return nil, err
		}
		return baseTransport
	}
	return transport
}

func proxyTestClient(normalizedProxyURL string, timeout time.Duration) (*http.Client, error) {
	parsed, err := url.Parse(normalizedProxyURL)
	if err != nil {
		return nil, fmt.Errorf("代理URL格式错误: %v", err)
	}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}

	if isSocksProxy(normalizedProxyURL) {
		dialer, err := createSocksDialer(normalizedProxyURL)
		if err != nil {
			return nil, err
		}
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.Dial(network, addr)
		}
	} else {
		transport.Proxy = http.ProxyURL(parsed)
	}

	return &http.Client{Timeout: timeout, Transport: transport}, nil
}

func directEgressTestClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			Proxy:           nil,
		},
	}
}

// CreateDirectHTTPClient 创建一个显式绕过所有代理的 HTTP 客户端。
//
// 仅用于「代理池自举」这类必须先能出网、才可能拿到代理的场景。若这里也走
// 代理策略，就会出现「池里没有可用代理 → 拉取代理的请求被拦 → 永远拿不到代理」
// 的死锁。Proxy 显式为 nil，意味着连 HTTP_PROXY 环境变量也不生效。
//
// 与 directEgressTestClient 不同，这里保留 TLS 证书校验：拉取代理列表访问的是
// 公开 HTTPS 端点，没有理由降级校验。
func CreateDirectHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			MaxIdleConns:          20,
			MaxIdleConnsPerHost:   10,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			ForceAttemptHTTP2:     true,
		},
	}
}

func egressURLSignature(urls []string) string {
	return strings.Join(urls, "|")
}

// EgressCheckURLs 返回当前生效的出口 IP 探测地址列表。
// 允许用 YOKAN_PROXY_EGRESS_CHECK_URLS 覆盖，便于在默认地址被墙的网络里
// 换成本地可达的回显服务，而不必重新编译。
func EgressCheckURLs() []string {
	raw := strings.TrimSpace(os.Getenv("YOKAN_PROXY_EGRESS_CHECK_URLS"))
	if raw == "" {
		return proxyEgressCheckURLs
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})
	urls := make([]string, 0, len(fields))
	for _, field := range fields {
		if trimmed := strings.TrimSpace(field); trimmed != "" {
			urls = append(urls, trimmed)
		}
	}
	if len(urls) == 0 {
		return proxyEgressCheckURLs
	}
	return urls
}

func currentDirectEgressIP(timeout time.Duration) (string, error) {
	signature := egressURLSignature(EgressCheckURLs())
	now := time.Now()

	directEgressMu.Lock()
	if directEgressSignature == signature && now.Sub(directEgressCheckedAt) < directEgressCacheTTL {
		ip := directEgressIP
		errText := directEgressErr
		directEgressMu.Unlock()
		if ip != "" {
			return ip, nil
		}
		if errText != "" {
			return "", fmt.Errorf("%s", errText)
		}
	} else {
		directEgressIP = ""
		directEgressErr = ""
		directEgressSignature = signature
		directEgressCheckedAt = time.Time{}
	}
	directEgressMu.Unlock()

	ip, _, err := fetchEgressIP(directEgressTestClient(timeout), timeout)
	errText := ""
	if err != nil {
		errText = err.Error()
	}

	directEgressMu.Lock()
	directEgressIP = ip
	directEgressErr = errText
	directEgressSignature = signature
	directEgressCheckedAt = time.Now()
	directEgressMu.Unlock()

	if err != nil {
		return "", err
	}
	return ip, nil
}

func fetchEgressIP(client *http.Client, timeout time.Duration) (string, int64, error) {
	if client == nil {
		return "", 0, fmt.Errorf("HTTP客户端为空")
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	urls := EgressCheckURLs()
	if len(urls) == 0 {
		return "", 0, fmt.Errorf("未配置出口IP检测地址")
	}
	// 每个探测地址单独限时：client.Timeout 是整轮的预算，如果排在前面的地址
	// 完全不可达，它会吃掉全部预算，后面的地址就没机会被尝试。这里给单个地址
	// 一半预算（不低于 minEgressProbeTimeout），并受整体 deadline 约束。
	probeBudget := timeout / 2
	if probeBudget < minEgressProbeTimeout {
		probeBudget = minEgressProbeTimeout
	}
	if probeBudget > timeout {
		probeBudget = timeout
	}
	deadline := time.Now().Add(timeout)

	var lastErr error
	for _, rawURL := range urls {
		rawURL = strings.TrimSpace(rawURL)
		if rawURL == "" {
			continue
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		probeTimeout := probeBudget
		if probeTimeout > remaining {
			probeTimeout = remaining
		}
		start := time.Now()
		body, statusCode, err := fetchEgressProbeBody(client, rawURL, probeTimeout)
		latency := time.Since(start).Milliseconds()
		if err != nil {
			lastErr = err
			continue
		}
		if statusCode < 200 || statusCode >= 400 {
			lastErr = fmt.Errorf("%s 返回状态码 %d", rawURL, statusCode)
			continue
		}
		ip := parseEgressIP(string(body))
		if ip == "" {
			lastErr = fmt.Errorf("%s 未返回有效出口IP: %q", rawURL, strings.TrimSpace(string(body)))
			continue
		}
		return ip, latency, nil
	}
	if lastErr != nil {
		return "", 0, lastErr
	}
	return "", 0, fmt.Errorf("未配置出口IP检测地址")
}

// fetchEgressProbeBody 用独立超时请求单个出口 IP 回显地址，最多读 512 字节。
func fetchEgressProbeBody(client *http.Client, rawURL string, timeout time.Duration) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}

func parseEgressIP(body string) string {
	body = strings.TrimSpace(body)
	body = strings.Trim(body, "\"'")
	for _, field := range strings.Fields(body) {
		candidate := strings.Trim(field, " \t\r\n\"'[],;")
		if ip := net.ParseIP(candidate); ip != nil {
			return ip.String()
		}
	}
	if ip := net.ParseIP(body); ip != nil {
		return ip.String()
	}
	return ""
}

// TestProxyDetailed 测试代理连通性并返回测速/状态细节。
func TestProxyDetailed(proxyURL, testURL string, timeout time.Duration) ProxyTestResult {
	result := ProxyTestResult{
		ProxyURL:  strings.TrimSpace(proxyURL),
		TestURL:   strings.TrimSpace(testURL),
		CheckedAt: time.Now().Format(time.RFC3339),
	}
	if result.TestURL == "" {
		result.TestURL = "https://www.baidu.com"
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	normalizedProxyURL, err := normalizeProxyURL(proxyURL)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	result.NormalizedURL = normalizedProxyURL
	client, err := proxyTestClient(normalizedProxyURL, timeout)
	if err != nil {
		result.Error = err.Error()
		return result
	}

	start := time.Now()
	resp, err := client.Get(result.TestURL)
	result.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	result.StatusCode = resp.StatusCode
	if resp.StatusCode <= 0 {
		result.Error = "代理健康检查未返回有效状态码"
		return result
	}

	observedIP, egressLatency, err := fetchEgressIP(client, timeout)
	if err != nil {
		result.Error = fmt.Sprintf("代理出口IP检测失败: %v", err)
		return result
	}
	if egressLatency > 0 {
		result.LatencyMS = egressLatency
	}
	result.ObservedIP = observedIP

	directIP, err := currentDirectEgressIP(timeout)
	if err != nil {
		result.Error = fmt.Sprintf("本机出口IP检测失败，无法确认代理是否隐藏真实IP: %v", err)
		return result
	}
	result.DirectIP = directIP
	result.EgressVerified = true
	result.EgressChanged = directIP != "" && observedIP != "" && observedIP != directIP
	if !result.EgressChanged {
		result.Error = fmt.Sprintf("代理出口未生效: 代理回显IP与本机直连IP相同 (%s)，目标仍会看到真实IP", directIP)
		return result
	}

	result.Success = true
	return result
}

// TestProxy 测试代理连通性（支持HTTP/HTTPS/SOCKS5）
func TestProxy(proxyURL string) error {
	result := TestProxyDetailed(proxyURL, "", 10*time.Second)
	if result.Success {
		return nil
	}
	if result.Error != "" {
		return fmt.Errorf("代理连接失败: %s", result.Error)
	}
	return fmt.Errorf("代理连接失败")
}
