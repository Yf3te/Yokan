package assets

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"io/ioutil"

	"gorm.io/gorm"

	subdomainScanner "yokantest2/internal/scanner/subdomain"
	"yokantest2/internal/utils"
)

// RetryConfig 重试配置
type RetryConfig struct {
	MaxRetries     int           // 最大重试次数
	RetryDelay     time.Duration // 重试延迟
	Timeout        time.Duration // 超时时间
	BackoffFactor  float64       // 退避因子(指数退避)
	MaxBackoffTime time.Duration // 最大退避时间
}

// CacheEntry 缓存条目
type CacheEntry struct {
	Subdomains []string
	Timestamp  time.Time
}

// SubdomainCache 子域名缓存（带TTL）
type SubdomainCache struct {
	cache map[string]map[string]*CacheEntry // domain -> source -> CacheEntry
	mu    sync.RWMutex
	ttl   time.Duration // 缓存有效期
}

// HTTPClientPool 全局HTTP客户端池
type HTTPClientPool struct {
	clients map[string]*http.Client
	mu      sync.RWMutex
}

var (
	globalClientPool *HTTPClientPool
	poolOnce         sync.Once
	globalCache      *SubdomainCache
	cacheOnce        sync.Once
)

// getHTTPClientPool 获取全局HTTP客户端池(单例)
func getHTTPClientPool() *HTTPClientPool {
	poolOnce.Do(func() {
		globalClientPool = &HTTPClientPool{
			clients: make(map[string]*http.Client),
		}
	})
	return globalClientPool
}

// GetClient 获取或创建HTTP客户端
func (p *HTTPClientPool) GetClient(source string, timeout time.Duration) *http.Client {
	p.mu.RLock()
	client, exists := p.clients[source]
	p.mu.RUnlock()

	if exists && client.Timeout == timeout {
		return client
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	// 双重检查
	if client, exists := p.clients[source]; exists && client.Timeout == timeout {
		return client
	}

	client = newSubdomainHTTPClientWithConfig(timeout, nil)

	p.clients[source] = client
	return client
}

func newSubdomainHTTPClientWithConfig(timeout time.Duration, cfg *utils.ProxyConfig) *http.Client {
	// 创建优化的HTTP客户端
	baseTransport := &http.Transport{
		// 连接池配置
		MaxIdleConns:        100,              // 最大空闲连接数
		MaxIdleConnsPerHost: 10,               // 每个主机最大空闲连接数
		MaxConnsPerHost:     50,               // 每个主机最大连接数
		IdleConnTimeout:     90 * time.Second, // 空闲连接超时

		// TCP配置
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second, // 连接超时
			KeepAlive: 30 * time.Second, // Keep-Alive时间
		}).DialContext,

		// TLS配置
		TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // 跳过证书验证(某些数据源需要)
		},

		// 其他优化
		DisableCompression:    false,
		ForceAttemptHTTP2:     true,
		ExpectContinueTimeout: 1 * time.Second,
	}
	managedTransport, err := utils.CreateManagedHTTPTransportWithConfig(cfg, baseTransport, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassSubdomain,
	})
	if err != nil {
		return utils.NewFailingHTTPClient(timeout, fmt.Errorf("子域名采集代理配置无效: %w", err))
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: managedTransport,
	}
}

// NewSubdomainCache 创建新的子域名缓存
func NewSubdomainCache(ttl time.Duration) *SubdomainCache {
	return &SubdomainCache{
		cache: make(map[string]map[string]*CacheEntry),
		ttl:   ttl,
	}
}

// getSubdomainCache 获取全局缓存实例(单例)
func getSubdomainCache() *SubdomainCache {
	cacheOnce.Do(func() {
		globalCache = NewSubdomainCache(24 * time.Hour) // 默认缓存24小时
	})
	return globalCache
}

// Get 获取缓存的子域名
func (c *SubdomainCache) Get(domain, source string) ([]string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if domainCache, exists := c.cache[domain]; exists {
		if entry, exists := domainCache[source]; exists {
			// 检查是否过期
			if time.Since(entry.Timestamp) < c.ttl {
				return entry.Subdomains, true
			}
		}
	}
	return nil, false
}

// Set 设置缓存
func (c *SubdomainCache) Set(domain, source string, subdomains []string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, exists := c.cache[domain]; !exists {
		c.cache[domain] = make(map[string]*CacheEntry)
	}

	c.cache[domain][source] = &CacheEntry{
		Subdomains: subdomains,
		Timestamp:  time.Now(),
	}
}

// Clear 清除指定域名的缓存
func (c *SubdomainCache) Clear(domain string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.cache, domain)
}

// ClearAll 清除所有缓存
func (c *SubdomainCache) ClearAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cache = make(map[string]map[string]*CacheEntry)
}

// GetStats 获取缓存统计信息
func (c *SubdomainCache) GetStats() map[string]interface{} {
	c.mu.RLock()
	defer c.mu.RUnlock()

	totalEntries := 0
	for _, domainCache := range c.cache {
		totalEntries += len(domainCache)
	}

	return map[string]interface{}{
		"domains":       len(c.cache),
		"total_entries": totalEntries,
		"ttl_hours":     c.ttl.Hours(),
	}
}

// 不同数据源的重试配置(优化版:快速失败，减少等待时间)
var sourceRetryConfigs = map[string]RetryConfig{
	"crt.sh": {
		MaxRetries:     1,                // 减少重试次数：3→1
		RetryDelay:     1 * time.Second,  // 减少延迟：2s→1s
		Timeout:        15 * time.Second, // 减少超时：60s→15s
		BackoffFactor:  1.5,
		MaxBackoffTime: 3 * time.Second,
	},
	"ArchiveOrg": {
		MaxRetries:     1,                // 减少重试次数：3→1
		RetryDelay:     1 * time.Second,  // 减少延迟：2s→1s
		Timeout:        15 * time.Second, // 大幅减少超时：90s→15s
		BackoffFactor:  1.5,
		MaxBackoffTime: 3 * time.Second,
	},
	"RapidDNS": {
		MaxRetries:     1,                // 减少重试次数：3→1
		RetryDelay:     1 * time.Second,  // 减少延迟：2s→1s
		Timeout:        15 * time.Second, // 减少超时：45s→15s
		BackoffFactor:  1.5,
		MaxBackoffTime: 3 * time.Second,
	},
	"HackerTarget": {
		MaxRetries:     1,                // 减少重试次数：3→1
		RetryDelay:     1 * time.Second,  // 减少延迟：2s→1s
		Timeout:        15 * time.Second, // 减少超时：45s→15s
		BackoffFactor:  1.5,
		MaxBackoffTime: 3 * time.Second,
	},
	"AlienVault": {
		MaxRetries:     1, // 减少重试次数：2→1
		RetryDelay:     500 * time.Millisecond,
		Timeout:        20 * time.Second, // 减少超时：60s→20s
		BackoffFactor:  1.5,
		MaxBackoffTime: 2 * time.Second,
	},
	"default": {
		MaxRetries:     1, // 减少重试次数：2→1
		RetryDelay:     500 * time.Millisecond,
		Timeout:        15 * time.Second, // 减少超时：30s→15s
		BackoffFactor:  1.5,
		MaxBackoffTime: 2 * time.Second,
	},
}

// getRetryConfig 获取数据源的重试配置
func getRetryConfig(source string) RetryConfig {
	if config, ok := sourceRetryConfigs[source]; ok {
		return config
	}
	return sourceRetryConfigs["default"]
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// isRetryableError 判断错误是否可重试（网络错误分类）
func isRetryableError(err error) bool {
	if err == nil {
		return false
	}

	errStr := err.Error()

	// 可重试的网络错误
	retryableErrors := []string{
		"timeout",
		"connection refused",
		"connection reset",
		"broken pipe",
		"no such host",
		"temporary failure",
		"i/o timeout",
		"EOF",
		"TLS handshake timeout",
	}

	for _, retryable := range retryableErrors {
		if strings.Contains(strings.ToLower(errStr), retryable) {
			return true
		}
	}

	// 不可重试的错误
	nonRetryableErrors := []string{
		"certificate",
		"x509",
		"invalid argument",
		"malformed",
	}

	for _, nonRetryable := range nonRetryableErrors {
		if strings.Contains(strings.ToLower(errStr), nonRetryable) {
			return false
		}
	}

	// 默认认为网络错误可重试
	return true
}

// httpGetWithRetry HTTP GET请求（带智能重试机制:指数退避+连接池复用+错误分类）
func httpGetWithRetry(url, source string, config RetryConfig) (*http.Response, error) {
	return httpGetWithRetryContext(context.Background(), url, source, config)
}

func httpGetWithRetryContext(ctx context.Context, url, source string, config RetryConfig) (*http.Response, error) {
	pool := getHTTPClientPool()
	client := pool.GetClient(source, config.Timeout)

	var lastErr error
	currentDelay := config.RetryDelay

	for attempt := 0; attempt <= config.MaxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if attempt > 0 {
			fmt.Printf("  🔄 [%s] 重试 %d/%d (延迟 %v)...\n", source, attempt, config.MaxRetries, currentDelay)
			if !sleepWithContext(ctx, currentDelay) {
				return nil, ctx.Err()
			}

			// 指数退避
			currentDelay = time.Duration(float64(currentDelay) * config.BackoffFactor)
			if currentDelay > config.MaxBackoffTime {
				currentDelay = config.MaxBackoffTime
			}
		}

		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if reqErr != nil {
			return nil, reqErr
		}
		resp, err := client.Do(req)

		// 成功
		if err == nil && resp.StatusCode == 200 {
			return resp, nil
		}

		// 错误处理和重试决策
		if err != nil {
			lastErr = err
			// 判断是否为可重试的网络错误
			if !isRetryableError(err) {
				fmt.Printf("  ❌ [%s] 不可重试的错误: %v\n", source, err)
				return nil, lastErr
			}
			fmt.Printf("  ⚠️ [%s] 网络错误(可重试): %v\n", source, err)
		} else {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			resp.Body.Close()

			// 状态码特定处理
			if resp.StatusCode == 429 {
				// 频率限制: 加倍延迟时间
				fmt.Printf("  ⏱️ [%s] 触发频率限制(429), 延长等待时间\n", source)
				currentDelay = currentDelay * 2
				if currentDelay > config.MaxBackoffTime {
					currentDelay = config.MaxBackoffTime
				}
				continue
			}

			// 5xx服务器错误: 值得重试
			if resp.StatusCode >= 500 {
				fmt.Printf("  🔧 [%s] 服务器错误(%d), 将重试\n", source, resp.StatusCode)
				continue
			}

			// 4xx客户端错误(除429): 不重试
			if resp.StatusCode >= 400 && resp.StatusCode < 500 {
				fmt.Printf("  🚫 [%s] 客户端错误(%d), 不重试\n", source, resp.StatusCode)
				return nil, lastErr
			}
		}
	}

	return nil, fmt.Errorf("重试%d次后仍失败: %v", config.MaxRetries, lastErr)
}

// httpDoWithRetry HTTP请求（带智能重试机制:指数退避+连接池复用+错误分类，支持自定义请求）
func httpDoWithRetry(req *http.Request, source string, config RetryConfig) (*http.Response, error) {
	pool := getHTTPClientPool()
	client := pool.GetClient(source, config.Timeout)
	ctx := req.Context()

	var lastErr error
	currentDelay := config.RetryDelay

	for attempt := 0; attempt <= config.MaxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if attempt > 0 {
			fmt.Printf("  🔄 [%s] 重试 %d/%d (延迟 %v)...\n", source, attempt, config.MaxRetries, currentDelay)
			if !sleepWithContext(ctx, currentDelay) {
				return nil, ctx.Err()
			}

			// 指数退避
			currentDelay = time.Duration(float64(currentDelay) * config.BackoffFactor)
			if currentDelay > config.MaxBackoffTime {
				currentDelay = config.MaxBackoffTime
			}
		}

		resp, err := client.Do(req)

		// 成功
		if err == nil && resp.StatusCode == 200 {
			return resp, nil
		}

		// 错误处理和重试决策
		if err != nil {
			lastErr = err
			// 判断是否为可重试的网络错误
			if !isRetryableError(err) {
				fmt.Printf("  ❌ [%s] 不可重试的错误: %v\n", source, err)
				return nil, lastErr
			}
			fmt.Printf("  ⚠️ [%s] 网络错误(可重试): %v\n", source, err)
		} else {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			resp.Body.Close()

			// 状态码特定处理
			if resp.StatusCode == 429 {
				// 频率限制: 加倍延迟时间
				fmt.Printf("  ⏱️ [%s] 触发频率限制(429), 延长等待时间\n", source)
				currentDelay = currentDelay * 2
				if currentDelay > config.MaxBackoffTime {
					currentDelay = config.MaxBackoffTime
				}
				continue
			}

			// 5xx服务器错误: 值得重试
			if resp.StatusCode >= 500 {
				fmt.Printf("  🔧 [%s] 服务器错误(%d), 将重试\n", source, resp.StatusCode)
				continue
			}

			// 4xx客户端错误(除429): 不重试
			if resp.StatusCode >= 400 && resp.StatusCode < 500 {
				fmt.Printf("  🚫 [%s] 客户端错误(%d), 不重试\n", source, resp.StatusCode)
				return nil, lastErr
			}
		}
	}

	return nil, fmt.Errorf("重试%d次后仍失败: %v", config.MaxRetries, lastErr)
}

// OptimizedSubdomainCollector 优化版子域名收集器
type OptimizedSubdomainCollector struct {
	*SubdomainCollector
}

// SubdomainCollector 子域名收集器
type SubdomainCollector struct {
	db         *gorm.DB
	configPath string
	dict       *SubdomainDict // 子域名字典管理器

	configOnce  sync.Once
	configCache map[string]interface{}
	configErr   error
	apiKeysOnce sync.Once
	apiKeys     map[string]string
	dnsCfgOnce  sync.Once
	dnsCfg      map[string]interface{}

	// 主动探测配置
	UseBrute         bool // DNS字典爆破
	UseJSCrawl       bool // JS/Header爬取
	UseZoneTransfer  bool // DNS区域传送
	UsePermutation   bool // 排列变异
	FilterWildcard   bool // 泛解析过滤
	BruteConcurrency int  // 爆破并发数
	UseHeaderMining  bool // HTTP响应头深度挖掘
	UseSearchDorking bool // 搜索引擎 dorking（Bing+百度）
}

// SubdomainCollectConfig 子域名收集统一配置
type SubdomainCollectConfig struct {
	Threads          int
	Timeout          int
	UseBrute         bool
	UseJSCrawl       bool
	UseZoneTransfer  bool
	UsePermutation   bool
	FilterWildcard   bool
	UseHeaderMining  bool
	UseSearchDorking bool
}

type SubdomainSourceResult struct {
	Domain     string
	Source     string
	Subdomains []string
}

// DefaultSubdomainCollectConfig 返回统一默认配置
func DefaultSubdomainCollectConfig() SubdomainCollectConfig {
	return SubdomainCollectConfig{
		Threads:          50,
		Timeout:          300,
		UseBrute:         false,
		UseJSCrawl:       true,
		UseZoneTransfer:  true,
		UsePermutation:   true,
		FilterWildcard:   true,
		UseHeaderMining:  true,
		UseSearchDorking: true,
	}
}

// NormalizeDomainInputs 统一解析和去重域名输入
func NormalizeDomainInputs(rawInputs ...string) []string {
	seen := make(map[string]bool)
	result := make([]string, 0)
	replacer := strings.NewReplacer(",", "\n", ";", "\n", "，", "\n", "\r", "\n", "\t", "\n", " ", "\n")

	for _, rawInput := range rawInputs {
		normalizedInput := replacer.Replace(strings.TrimSpace(rawInput))
		if normalizedInput == "" {
			continue
		}

		for _, item := range strings.Split(normalizedInput, "\n") {
			candidate := cleanDomainString(item)
			if candidate == "" || seen[candidate] {
				continue
			}
			if net.ParseIP(candidate) != nil {
				continue
			}
			if strings.Contains(candidate, "*") || !strings.Contains(candidate, ".") {
				continue
			}

			seen[candidate] = true
			result = append(result, candidate)
		}
	}

	return result
}

// ApplyConfig 应用统一收集配置
func (s *SubdomainCollector) ApplyConfig(config SubdomainCollectConfig) SubdomainCollectConfig {
	effective := DefaultSubdomainCollectConfig()
	if config.Threads > 0 {
		effective.Threads = config.Threads
	}
	if config.Timeout > 0 {
		effective.Timeout = config.Timeout
	}

	effective.UseBrute = config.UseBrute
	effective.UseJSCrawl = config.UseJSCrawl
	effective.UseZoneTransfer = config.UseZoneTransfer
	effective.UsePermutation = config.UsePermutation
	effective.FilterWildcard = config.FilterWildcard
	effective.UseHeaderMining = config.UseHeaderMining
	effective.UseSearchDorking = config.UseSearchDorking

	s.UseBrute = effective.UseBrute
	s.UseJSCrawl = effective.UseJSCrawl
	s.UseZoneTransfer = effective.UseZoneTransfer
	s.UsePermutation = effective.UsePermutation
	s.FilterWildcard = effective.FilterWildcard
	s.UseHeaderMining = effective.UseHeaderMining
	s.UseSearchDorking = effective.UseSearchDorking
	s.BruteConcurrency = effective.Threads

	return effective
}

func (s *SubdomainCollector) hasActiveProbesEnabled() bool {
	return s.UseBrute || s.UseJSCrawl || s.UseZoneTransfer || s.UsePermutation ||
		s.UseHeaderMining || s.UseSearchDorking
}

func dedupeSubdomainsForRootDomain(rootDomain string, subdomains []string) []string {
	seen := make(map[string]bool)
	result := make([]string, 0, len(subdomains))

	for _, subdomain := range subdomains {
		cleaned := cleanDomainString(subdomain)
		if cleaned == "" || seen[cleaned] {
			continue
		}
		if !isValidSubdomain(cleaned, rootDomain) {
			continue
		}
		seen[cleaned] = true
		result = append(result, cleaned)
	}

	return result
}

func mergeUniqueSubdomains(rootDomain string, lists ...[]string) []string {
	seen := make(map[string]bool)
	result := make([]string, 0)

	for _, list := range lists {
		for _, subdomain := range list {
			cleaned := cleanDomainString(subdomain)
			if cleaned == "" || seen[cleaned] {
				continue
			}
			if !isValidSubdomain(cleaned, rootDomain) {
				continue
			}
			seen[cleaned] = true
			result = append(result, cleaned)
		}
	}

	return result
}

func (s *SubdomainCollector) domainCollectionConcurrency(totalDomains int) int {
	if totalDomains <= 1 {
		return 1
	}

	concurrency := 2
	switch {
	case totalDomains >= 20:
		concurrency = 8
	case totalDomains >= 10:
		concurrency = 6
	case totalDomains >= 4:
		concurrency = 4
	case totalDomains >= 2:
		concurrency = 2
	}
	if s.BruteConcurrency > 0 && concurrency > s.BruteConcurrency {
		concurrency = s.BruteConcurrency
	}
	if concurrency > totalDomains {
		concurrency = totalDomains
	}

	return concurrency
}

func (s *SubdomainCollector) sourceConcurrency(totalDomains, sourcesPerDomain int) int {
	domainConcurrency := s.domainCollectionConcurrency(totalDomains)
	concurrency := domainConcurrency * 4
	if concurrency < 4 {
		concurrency = 4
	}
	if s.BruteConcurrency > 0 && concurrency > s.BruteConcurrency {
		concurrency = s.BruteConcurrency
	}
	if concurrency > 24 {
		concurrency = 24
	}
	maxJobs := totalDomains * sourcesPerDomain
	if maxJobs > 0 && concurrency > maxJobs {
		concurrency = maxJobs
	}
	if concurrency < 1 {
		concurrency = 1
	}
	return concurrency
}

func (s *SubdomainCollector) learnFromDomainResults(domain string, subdomains []string) {
	if s.dict == nil || len(subdomains) == 0 {
		return
	}

	newCount, newPrefixes := s.dict.LearnFromSubdomains(subdomains, domain)
	if newCount <= 0 {
		return
	}

	fmt.Printf("📚 字典学习: 从 %s 学习到 %d 个新前缀\n", domain, newCount)
	if err := s.dict.Save(newPrefixes); err != nil {
		fmt.Printf("⚠️ 保存字典失败: %v\n", err)
	}
}

func (s *SubdomainCollector) collectSubdomainsIndividually(domains []string, taskId uint, onResult func(domain string, subdomains []string)) (map[string][]string, error) {
	return s.collectSubdomainsIndividuallyContext(context.Background(), domains, taskId, onResult)
}

func (s *SubdomainCollector) collectSubdomainsIndividuallyContext(ctx context.Context, domains []string, taskId uint, onResult func(domain string, subdomains []string)) (map[string][]string, error) {
	type domainResult struct {
		domain     string
		subdomains []string
		err        error
	}

	results := make(map[string][]string, len(domains))
	resultCh := make(chan domainResult, len(domains))
	semaphore := make(chan struct{}, s.domainCollectionConcurrency(len(domains)))
	var wg sync.WaitGroup

	for _, domain := range domains {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(currentDomain string) {
			defer wg.Done()
			select {
			case <-ctx.Done():
				resultCh <- domainResult{domain: currentDomain, err: ctx.Err()}
				return
			case semaphore <- struct{}{}:
			}
			defer func() { <-semaphore }()

			subdomains, err := s.CollectSubdomainsContext(ctx, currentDomain, taskId)
			if err != nil {
				resultCh <- domainResult{domain: currentDomain, err: err}
				return
			}

			resultCh <- domainResult{
				domain:     currentDomain,
				subdomains: dedupeSubdomainsForRootDomain(currentDomain, subdomains),
			}
		}(domain)
	}

	go func() {
		wg.Wait()
		close(resultCh)
	}()

	for item := range resultCh {
		if item.err != nil {
			fmt.Printf("⚠️ %s 子域名收集失败，已跳过: %v\n", item.domain, item.err)
			results[item.domain] = []string{}
			if onResult != nil {
				onResult(item.domain, []string{})
			}
			continue
		}

		results[item.domain] = item.subdomains
		if onResult != nil {
			onResult(item.domain, item.subdomains)
		}
	}

	return results, nil
}

// CollectSubdomainsMulti 统一多域名子域名收集入口
func (s *SubdomainCollector) CollectSubdomainsMulti(domains []string, taskId uint, onResult func(domain string, subdomains []string)) (map[string][]string, error) {
	return s.CollectSubdomainsMultiContext(context.Background(), domains, taskId, onResult, nil)
}

func (s *SubdomainCollector) CollectSubdomainsMultiContext(ctx context.Context, domains []string, taskId uint, onResult func(domain string, subdomains []string), onSourceResult func(SubdomainSourceResult)) (map[string][]string, error) {
	normalizedDomains := NormalizeDomainInputs(domains...)
	results := make(map[string][]string, len(normalizedDomains))
	if len(normalizedDomains) == 0 {
		return results, nil
	}
	if err := ctx.Err(); err != nil {
		return results, err
	}

	if len(normalizedDomains) == 1 {
		return s.collectSubdomainsIndividuallyContext(ctx, normalizedDomains, taskId, onResult)
	}

	fmt.Printf("🚀 开始统一批量子域名收集: %d 个域名\n", len(normalizedDomains))
	passiveResults, batchErr := s.CollectSubdomainsBatchContext(ctx, normalizedDomains, taskId, onSourceResult)
	if batchErr != nil {
		if err := ctx.Err(); err != nil {
			if passiveResults == nil {
				passiveResults = make(map[string][]string, len(normalizedDomains))
			}
			return passiveResults, err
		}
		fmt.Printf("⚠️ 批量子域名收集失败，回退逐域模式: %v\n", batchErr)
		return s.collectSubdomainsIndividuallyContext(ctx, normalizedDomains, taskId, onResult)
	}
	if passiveResults == nil {
		passiveResults = make(map[string][]string, len(normalizedDomains))
	}

	if !s.hasActiveProbesEnabled() {
		for _, domain := range normalizedDomains {
			finalSubdomains := dedupeSubdomainsForRootDomain(domain, passiveResults[domain])
			results[domain] = finalSubdomains
			if onResult != nil {
				onResult(domain, finalSubdomains)
			}
		}
		return results, nil
	}

	type domainResult struct {
		domain     string
		subdomains []string
	}

	resultCh := make(chan domainResult, len(normalizedDomains))
	semaphore := make(chan struct{}, s.domainCollectionConcurrency(len(normalizedDomains)))
	var wg sync.WaitGroup

	for _, domain := range normalizedDomains {
		if ctx.Err() != nil {
			break
		}
		passiveSubdomains := dedupeSubdomainsForRootDomain(domain, passiveResults[domain])
		wg.Add(1)
		go func(currentDomain string, existingSubdomains []string) {
			defer wg.Done()
			select {
			case <-ctx.Done():
				resultCh <- domainResult{domain: currentDomain, subdomains: existingSubdomains}
				return
			case semaphore <- struct{}{}:
			}
			defer func() { <-semaphore }()

			activeSubdomains := s.runActiveProbesContext(ctx, currentDomain, existingSubdomains)
			finalSubdomains := mergeUniqueSubdomains(currentDomain, existingSubdomains, activeSubdomains)
			s.learnFromDomainResults(currentDomain, finalSubdomains)
			resultCh <- domainResult{domain: currentDomain, subdomains: finalSubdomains}
		}(domain, passiveSubdomains)
	}

	go func() {
		wg.Wait()
		close(resultCh)
	}()

	for item := range resultCh {
		results[item.domain] = item.subdomains
		if onResult != nil {
			onResult(item.domain, item.subdomains)
		}
	}

	if err := ctx.Err(); err != nil {
		return results, err
	}
	return results, nil
}

// NewSubdomainCollector 创建新的子域名收集器
func NewSubdomainCollector(db *gorm.DB) *SubdomainCollector {
	// 初始化子域名字典（TXT格式）
	dict, err := NewSubdomainDict("data/subdomain_dict.txt")
	if err != nil {
		fmt.Printf("⚠️ 加载子域名字典失败: %v，将使用空字典\n", err)
		dict = nil
	}

	return &SubdomainCollector{
		db:         db,
		configPath: "data/global-config.json", // 全局配置文件路径
		dict:       dict,                      // 子域名字典管理器
	}
}

// CollectSubdomainsResult 子域名收集结果
type CollectSubdomainsResult struct {
	Domain     string   `json:"domain"`
	Subdomains []string `json:"subdomains"`
	Source     string   `json:"source"`
	Error      string   `json:"error,omitempty"`
}

// CollectSubdomains 收集子域名 (优化版：优先级排序+快速失败)
func (s *SubdomainCollector) CollectSubdomains(domain string, taskId uint) ([]string, error) {
	return s.CollectSubdomainsContext(context.Background(), domain, taskId)
}

func (s *SubdomainCollector) CollectSubdomainsContext(ctx context.Context, domain string, taskId uint) ([]string, error) {
	fmt.Printf("🚀 开始收集子域名: %s (任务ID: %d)\n", domain, taskId)
	var allSubdomains []string
	var mu sync.Mutex // 保护allSubdomains

	// 数据源按优先级分组（高质量优先，低质量/慢速源靠后）
	highPrioritySources := []string{
		"FOFA",                      // 高质量：网络空间测绘
		"Hunter",                    // 高质量：网络空间测绘
		"SecurityTrails",            // 高质量：DNS历史
		"AlienVault",                // 高质量：威胁情报
		"SubdomainCollectionEngine", // crt.sh证书透明度
	}

	mediumPrioritySources := []string{
		"RapidDNS",    // 中等质量：免费DNS查询
		"CertSpotter", // 中等质量：证书透明度 API
		"URLScan",     // 中等质量：URLScan 被动收录
		"Censys",      // 中等质量：证书查询
		"VirusTotal",  // 中等质量：被动DNS
		"ZoomEye",     // 中等质量：网络测绘
		"Shodan",      // 中等质量：网络测绘
		"ThreatMiner", // 中等质量：威胁情报
	}

	lowPrioritySources := []string{
		"ArchiveOrg",               // 低质量：经常超时
		"HackerTarget",             // 低质量：经常超时
		"DNSHistory",               // 低质量：经常超时
		"SearchEngines",            // 低质量：需要解析HTML
		"SubdomainEnumerationTool", // DNS枚举（可选）
	}

	var wg sync.WaitGroup

	// 并发执行高优先级数据源
	for _, source := range highPrioritySources {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(src string) {
			defer wg.Done()
			subdomains, err := s.fetchFromSourceContext(ctx, domain, src)
			if err != nil {
				// 静默跳过错误（避免日志污染）
				return
			}
			if subdomains != nil && len(subdomains) > 0 {
				mu.Lock()
				allSubdomains = append(allSubdomains, subdomains...)
				mu.Unlock()
				fmt.Printf("✅ [%s] 收集到 %d 个子域名\n", src, len(subdomains))
			}
		}(source)
	}

	// 并发执行中优先级数据源
	for _, source := range mediumPrioritySources {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(src string) {
			defer wg.Done()
			subdomains, err := s.fetchFromSourceContext(ctx, domain, src)
			if err != nil {
				// 静默跳过错误
				return
			}
			if subdomains != nil && len(subdomains) > 0 {
				mu.Lock()
				allSubdomains = append(allSubdomains, subdomains...)
				mu.Unlock()
				fmt.Printf("✅ [%s] 收集到 %d 个子域名\n", src, len(subdomains))
			}
		}(source)
	}

	// 低优先级数据源：带超时保护并发执行，超时自动跳过
	lowCtx, lowCancel := context.WithTimeout(ctx, 30*time.Second)
	defer lowCancel()
	_ = lowCtx
	for _, source := range lowPrioritySources {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(src string) {
			defer wg.Done()
			done := make(chan struct{}, 1)
			var subs []string
			go func() {
				result, err := s.fetchFromSourceContext(lowCtx, domain, src)
				if err == nil && len(result) > 0 {
					subs = result
				}
				done <- struct{}{}
			}()
			select {
			case <-done:
				if len(subs) > 0 {
					mu.Lock()
					allSubdomains = append(allSubdomains, subs...)
					mu.Unlock()
					fmt.Printf("✅ [%s] 收集到 %d 个子域名\n", src, len(subs))
				}
			case <-lowCtx.Done():
				fmt.Printf("⏱️ [%s] 超时跳过\n", src)
			}
		}(source)
	}

	wg.Wait()
	if err := ctx.Err(); err != nil {
		return allSubdomains, err
	}

	// 去重
	uniqueSubdomains := make(map[string]bool)
	var result []string
	for _, sub := range allSubdomains {
		if !uniqueSubdomains[sub] {
			uniqueSubdomains[sub] = true
			result = append(result, sub)
		}
	}

	fmt.Printf("✅ 被动收集完成: %s, 找到 %d 个唯一子域名\n", domain, len(result))

	// === 主动探测阶段 ===
	activeResults := s.runActiveProbesContext(ctx, domain, result)
	if len(activeResults) > 0 {
		for _, sub := range activeResults {
			if !uniqueSubdomains[sub] {
				uniqueSubdomains[sub] = true
				result = append(result, sub)
			}
		}
		fmt.Printf("✅ 主动探测新增 %d 个子域名，总计 %d 个\n", len(activeResults), len(result))
	}

	fmt.Printf("✅ 子域名收集完成: %s, 总共找到 %d 个唯一子域名\n", domain, len(result))

	// 🎓 自动学习：将收集到的子域名前缀保存到字典中
	if s.dict != nil && len(result) > 0 {
		newCount, newPrefixes := s.dict.LearnFromSubdomains(result, domain)
		if newCount > 0 {
			fmt.Printf("📚 字典学习: 从 %s 学习到 %d 个新前缀\n", domain, newCount)

			// 保存新学习的前缀到TXT文件
			if err := s.dict.Save(newPrefixes); err != nil {
				fmt.Printf("⚠️ 保存字典失败: %v\n", err)
			} else {
				fmt.Printf("💾 字典已保存: %s\n", s.dict.GetStats())
			}
		}
	}

	return result, nil
}

// runActiveProbes 执行主动探测模块（DNS爆破、JS爬取、区域传送、排列变异、响应头挖掘、搜索引擎dorking）
func (s *SubdomainCollector) runActiveProbes(domain string, existingSubdomains []string) []string {
	return s.runActiveProbesContext(context.Background(), domain, existingSubdomains)
}

func (s *SubdomainCollector) runActiveProbesContext(ctx context.Context, domain string, existingSubdomains []string) []string {
	if !s.UseBrute && !s.UseJSCrawl && !s.UseZoneTransfer && !s.UsePermutation &&
		!s.UseHeaderMining && !s.UseSearchDorking {
		return nil // 未启用任何主动探测
	}

	fmt.Printf("🔥 开始主动探测: domain=%s, Brute=%v, JSCrawl=%v, ZoneTransfer=%v, Permutation=%v, HeaderMining=%v, SearchDorking=%v\n",
		domain, s.UseBrute, s.UseJSCrawl, s.UseZoneTransfer, s.UsePermutation, s.UseHeaderMining, s.UseSearchDorking)

	if ctx == nil {
		ctx = context.Background()
	}
	rawDNSAllowed := utils.EnsureRawDirectDialAllowed(nil, utils.ProxyClassSubdomain, "子域名主动DNS探测") == nil
	if !rawDNSAllowed {
		fmt.Printf("⚠️ [Subdomain] 全局代理池已覆盖子域名流量；DNS爆破、区域传送和DNS排列验证已停止，HTTP/API数据源继续走代理\n")
	}

	var allNew []string
	var mu sync.Mutex
	existingSet := make(map[string]bool)
	for _, sub := range existingSubdomains {
		existingSet[strings.ToLower(sub)] = true
	}

	// 泛解析IP集合（Phase 1 检测后写入，Phase 3 读取）
	var wildcardIPs map[string]bool
	var wildcardMu sync.Mutex

	addNew := func(subs []string) {
		mu.Lock()
		defer mu.Unlock()
		for _, sub := range subs {
			sub = strings.ToLower(sub)
			if !existingSet[sub] {
				existingSet[sub] = true
				allNew = append(allNew, sub)
			}
		}
	}

	concurrency := s.BruteConcurrency
	if concurrency <= 0 {
		concurrency = 200
	}
	dnsServers := []string{"8.8.8.8:53", "1.1.1.1:53", "114.114.114.114:53"}

	// Phase 1: DNS爆破 + 区域传送（并行）
	var wg1 sync.WaitGroup

	if s.UseBrute && rawDNSAllowed {
		wg1.Add(1)
		go func() {
			defer wg1.Done()
			bf := subdomainScanner.NewBruteForcer(dnsServers, concurrency, 3*time.Second, nil)
			if s.FilterWildcard {
				_, wIPs := bf.DetectWildcard(ctx, domain)
				wildcardMu.Lock()
				wildcardIPs = make(map[string]bool, len(wIPs))
				for _, ip := range wIPs {
					wildcardIPs[ip] = true
				}
				wildcardMu.Unlock()
			}
			var prefixes []string
			if s.dict != nil {
				prefixes = s.dict.GetAllPrefixes()
			}
			if len(prefixes) == 0 {
				prefixes = subdomainScanner.GetDefaultPrefixes()
			}
			results := bf.BruteForce(ctx, domain, prefixes)
			var subs []string
			for _, r := range results {
				subs = append(subs, r.Domain)
			}
			addNew(subs)
		}()
	}

	if s.UseZoneTransfer && rawDNSAllowed {
		wg1.Add(1)
		go func() {
			defer wg1.Done()
			zt := subdomainScanner.NewZoneTransferScanner(10*time.Second, nil)
			results := zt.Scan(ctx, domain)
			var subs []string
			for _, r := range results {
				subs = append(subs, r.Domain)
			}
			addNew(subs)
		}()
	}

	wg1.Wait()

	// Phase 2: JS爬取 + 排列变异（依赖Phase 1结果）
	var wg2 sync.WaitGroup
	// 合并已有+新发现的子域名
	allKnown := make([]string, 0, len(existingSubdomains)+len(allNew))
	allKnown = append(allKnown, existingSubdomains...)
	allKnown = append(allKnown, allNew...)

	if s.UseJSCrawl && len(allKnown) > 0 {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			var urls []string
			for _, d := range allKnown {
				urls = append(urls, "https://"+d)
			}
			// 最多爬取200个URL（提升覆盖率）
			if len(urls) > 200 {
				urls = urls[:200]
			}
			ws := subdomainScanner.NewWebScraper(domain, 10, 15*time.Second, nil)
			results := ws.ScrapeAll(ctx, urls)
			var subs []string
			for _, r := range results {
				subs = append(subs, r.Domain)
			}
			addNew(subs)
		}()
	}

	if s.UsePermutation && rawDNSAllowed && len(allKnown) > 0 {
		wg2.Add(1)
		go func() {
			defer wg2.Done()
			bf := subdomainScanner.NewBruteForcer(dnsServers, concurrency, 3*time.Second, nil)
			if s.FilterWildcard {
				bf.DetectWildcard(ctx, domain)
			}
			results := bf.Permutate(ctx, domain, allKnown)
			var subs []string
			for _, r := range results {
				subs = append(subs, r.Domain)
			}
			addNew(subs)
		}()
	}

	wg2.Wait()

	// addNewFiltered: Phase 3 专用，在 addNew 前并发校验泛解析IP
	addNewFiltered := func(subs []string) {
		if !rawDNSAllowed {
			addNew(subs)
			return
		}
		wildcardMu.Lock()
		wIPs := wildcardIPs
		wildcardMu.Unlock()
		if !s.FilterWildcard || len(wIPs) == 0 {
			addNew(subs)
			return
		}
		var filtered []string
		var fmu sync.Mutex
		sem := make(chan struct{}, 30)
		var fwg sync.WaitGroup
		resolver := &net.Resolver{}
		for _, sub := range subs {
			sub := sub
			fwg.Add(1)
			sem <- struct{}{}
			go func() {
				defer func() { <-sem; fwg.Done() }()
				addrs, err := resolver.LookupHost(ctx, sub)
				if err != nil || len(addrs) == 0 {
					fmu.Lock()
					filtered = append(filtered, sub)
					fmu.Unlock()
					return
				}
				allWild := true
				for _, ip := range addrs {
					if !wIPs[ip] {
						allWild = false
						break
					}
				}
				if !allWild {
					fmu.Lock()
					filtered = append(filtered, sub)
					fmu.Unlock()
				}
			}()
		}
		fwg.Wait()
		addNew(filtered)
	}

	// Phase 3: 响应头挖掘 + 搜索引擎 dorking（独立于 Phase 1/2，并行执行）
	var wg3 sync.WaitGroup
	allKnown2 := make([]string, 0, len(existingSubdomains)+len(allNew))
	allKnown2 = append(allKnown2, existingSubdomains...)
	allKnown2 = append(allKnown2, allNew...)

	if s.UseHeaderMining && len(allKnown2) > 0 {
		wg3.Add(1)
		go func() {
			defer wg3.Done()
			var urls []string
			for _, d := range allKnown2 {
				urls = append(urls, "https://"+d)
				urls = append(urls, "http://"+d)
			}
			// 最多扫描300个URL（https+http各一半）
			if len(urls) > 300 {
				urls = urls[:300]
			}
			miner := subdomainScanner.NewHeaderMiner(domain, 30, 8*time.Second, nil)
			results := miner.MineAll(ctx, urls)
			var subs []string
			for _, r := range results {
				subs = append(subs, r.Domain)
			}
			addNewFiltered(subs)
			fmt.Printf("✅ [HeaderMining] 新增 %d 个子域名\n", len(subs))
		}()
	}

	if s.UseSearchDorking {
		wg3.Add(1)
		go func() {
			defer wg3.Done()
			dorker := subdomainScanner.NewSearchDorker(domain, 15*time.Second, nil)
			results := dorker.Dork(ctx)
			var subs []string
			for _, r := range results {
				subs = append(subs, r.Domain)
			}
			addNewFiltered(subs)
			fmt.Printf("✅ [SearchDorking] 新增 %d 个子域名\n", len(subs))
		}()
	}

	wg3.Wait()

	fmt.Printf("🔥 主动探测完成，新发现 %d 个子域名\n", len(allNew))
	return allNew
}

// CollectSubdomainsBatch 批量收集子域名（使用联合查询优化）
func (s *SubdomainCollector) CollectSubdomainsBatch(domains []string, taskId uint) (map[string][]string, error) {
	return s.CollectSubdomainsBatchContext(context.Background(), domains, taskId, nil)
}

func (s *SubdomainCollector) CollectSubdomainsBatchContext(ctx context.Context, domains []string, taskId uint, onSourceResult func(SubdomainSourceResult)) (map[string][]string, error) {
	fmt.Printf("🚀 开始批量收集子域名: %d个域名 (任务ID: %d)\n", len(domains), taskId)

	if len(domains) == 0 {
		return map[string][]string{}, nil
	}
	if err := ctx.Err(); err != nil {
		return map[string][]string{}, err
	}

	// 结果映射: domain -> subdomains
	results := make(map[string][]string)
	var mu sync.Mutex // 保护results

	emit := func(source, domain string, subs []string) {
		if onSourceResult == nil || len(subs) == 0 {
			return
		}
		onSourceResult(SubdomainSourceResult{Domain: domain, Source: source, Subdomains: dedupeSubdomainsForRootDomain(domain, subs)})
	}

	var wg sync.WaitGroup

	// 支持批量查询的数据源
	batchSources := []string{
		"FOFA",    // 支持联合查询: host="a" || host="b"
		"Hunter",  // 支持联合查询: domain.suffix="a" || domain.suffix="b"
		"Shodan",  // 支持联合查询: hostname:a OR hostname:b
		"ZoomEye", // 支持联合查询: site:a OR site:b
	}

	// 对于支持批量查询的数据源,使用批量接口
	for _, source := range batchSources {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(src string) {
			defer wg.Done()

			var batchResults map[string][]string
			var err error

			switch src {
			case "FOFA":
				batchResults, err = s.fetchFromFOFABatchContext(ctx, domains)
			case "Hunter":
				batchResults, err = s.fetchFromHunterBatchContext(ctx, domains)
			case "Shodan":
				batchResults, err = s.fetchFromShodanBatchContext(ctx, domains)
			case "ZoomEye":
				batchResults, err = s.fetchFromZoomEyeBatchContext(ctx, domains)
			}

			if err != nil {
				fmt.Printf("❌ [%s] 批量收集失败: %v\n", src, err)
				return
			}

			if batchResults != nil && len(batchResults) > 0 {
				mu.Lock()
				for domain, subs := range batchResults {
					results[domain] = append(results[domain], subs...)
				}
				mu.Unlock()

				totalSubs := 0
				for domain, subs := range batchResults {
					totalSubs += len(subs)
					emit(src, domain, subs)
				}
				fmt.Printf("✅ [%s] 批量收集到 %d 个子域名 (覆盖 %d 个域名)\n", src, totalSubs, len(batchResults))
			}
		}(source)
	}

	// 对于不支持批量查询的数据源,仍然单独查询每个域名
	otherSources := []string{
		"SubdomainCollectionEngine", // crt.sh证书透明度
		"CertSpotter",               // CertSpotter 证书透明度
		"URLScan",                   // URLScan 被动 URL 索引
		"ArchiveOrg",                // Archive.org
		"AlienVault",                // AlienVault威胁情报
		"RapidDNS",                  // RapidDNS
		"HackerTarget",              // HackerTarget
		"ThreatMiner",               // ThreatMiner
		"Censys",                    // Censys证书查询
		"SecurityTrails",            // SecurityTrails DNS历史
		"VirusTotal",                // VirusTotal被动DNS
		"SubdomainEnumerationTool",  // DNS枚举
		"SearchEngines",             // 搜索引擎
		"DNSHistory",                // DNS历史记录
	}

	// 固定 worker pool 查询其他数据源，避免为每个 domain+source 无限创建 goroutine
	type sourceJob struct {
		domain string
		source string
	}
	jobs := make(chan sourceJob)
	otherConcurrency := s.sourceConcurrency(len(domains), len(otherSources))
	for i := 0; i < otherConcurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				if ctx.Err() != nil {
					continue
				}
				subdomains, err := s.fetchFromSourceContext(ctx, job.domain, job.source)
				if err != nil {
					// 静默跳过错误
					continue
				}
				if len(subdomains) > 0 {
					mu.Lock()
					results[job.domain] = append(results[job.domain], subdomains...)
					mu.Unlock()
					emit(job.source, job.domain, subdomains)
				}
			}
		}()
	}

feedLoop:
	for _, domain := range domains {
		for _, source := range otherSources {
			select {
			case <-ctx.Done():
				break feedLoop
			case jobs <- sourceJob{domain: domain, source: source}:
			}
		}
	}
	close(jobs)

	wg.Wait()
	if err := ctx.Err(); err != nil {
		return results, err
	}

	// 对每个域名的结果去重
	for domain, subs := range results {
		uniqueList := dedupeSubdomainsForRootDomain(domain, subs)
		results[domain] = uniqueList

		fmt.Printf("✅ [%s] 总共找到 %d 个唯一子域名\n", domain, len(uniqueList))

		// 字典学习
		if s.dict != nil && len(uniqueList) > 0 {
			newCount, newPrefixes := s.dict.LearnFromSubdomains(uniqueList, domain)
			if newCount > 0 {
				fmt.Printf("📚 字典学习: 从 %s 学习到 %d 个新前缀\n", domain, newCount)
				if err := s.dict.Save(newPrefixes); err != nil {
					fmt.Printf("⚠️ 保存字典失败: %v\n", err)
				}
			}
		}
	}

	fmt.Printf("✅ 批量子域名收集完成: %d个域名\n", len(domains))
	return results, nil
}

// FOFATimeRange FOFA时间段定义
type FOFATimeRange struct {
	Start string // 开始时间 YYYY-MM-DD 或 YYYY
	End   string // 结束时间 YYYY-MM-DD 或 YYYY
	Label string // 标签描述
}

// fetchFromFOFABatch 从FOFA批量获取子域名（使用联合查询 + 分时间段导出）
func (s *SubdomainCollector) fetchFromFOFABatch(domains []string) (map[string][]string, error) {
	return s.fetchFromFOFABatchContext(context.Background(), domains)
}

func (s *SubdomainCollector) fetchFromFOFABatchContext(ctx context.Context, domains []string) (map[string][]string, error) {
	fmt.Printf("🔍 FOFA批量查询: %d个域名\n", len(domains))

	if len(domains) == 0 {
		return map[string][]string{}, nil
	}

	// 从全局配置获取API密钥
	apiKeys := s.getAPIKeys()
	apiKey := apiKeys["fofa_key"]
	email := apiKeys["fofa_email"]

	if apiKey == "" || email == "" {
		fmt.Printf("  ⚠️ FOFA API Key 未配置，跳过\n")
		return nil, nil
	}

	fmt.Printf("  ✅ FOFA API Key 已配置，开始智能分时间段查询...\n")

	// 构建联合查询基础: host="a.com" || host="b.com"
	var queryParts []string
	for _, domain := range domains {
		queryParts = append(queryParts, fmt.Sprintf(`host="%s"`, domain))
	}
	baseQuery := "(" + strings.Join(queryParts, " || ") + ")"

	// 结果映射
	results := make(map[string][]string)
	subdomainsMap := make(map[string]map[string]bool)
	for _, domain := range domains {
		results[domain] = []string{}
		subdomainsMap[domain] = make(map[string]bool)
	}

	// 复用HTTP客户端
	pool := getHTTPClientPool()
	client := pool.GetClient("FOFA", 45*time.Second)

	// 先查询总数，决定是否需要分时间段
	totalCount, err := s.fofaGetTotalCountContext(ctx, client, email, apiKey, baseQuery)
	if err != nil {
		fmt.Printf("  ⚠️ FOFA查询总数失败: %v\n", err)
		totalCount = 0
	}

	fmt.Printf("  📊 FOFA总数据量: %d 条\n", totalCount)

	// 如果数据量小于10000，直接查询
	if totalCount <= 10000 {
		fmt.Printf("  ✅ 数据量较小，直接查询...\n")
		subs, fetchedCount := s.fofaFetchWithQueryContext(ctx, client, email, apiKey, baseQuery, domains)
		for domain, domainSubs := range subs {
			for sub := range domainSubs {
				subdomainsMap[domain][sub] = true
			}
		}
		fmt.Printf("  ✅ FOFA直接查询完成: %d条数据\n", fetchedCount)
	} else {
		// 数据量大于10000，使用分时间段查询
		fmt.Printf("  🔄 数据量超过10000，启用智能分时间段查询...\n")

		// 动态生成时间段
		timeRanges := s.fofaGenerateTimeRangesContext(ctx, client, email, apiKey, baseQuery, totalCount)

		totalFetched := 0
		for i, tr := range timeRanges {
			// 构建带时间条件的查询
			timeQuery := fmt.Sprintf(`%s && after="%s" && before="%s"`, baseQuery, tr.Start, tr.End)

			fmt.Printf("  📅 [%d/%d] 时间段 %s: %s ~ %s\n", i+1, len(timeRanges), tr.Label, tr.Start, tr.End)

			subs, fetchedCount := s.fofaFetchWithQueryContext(ctx, client, email, apiKey, timeQuery, domains)
			for domain, domainSubs := range subs {
				for sub := range domainSubs {
					subdomainsMap[domain][sub] = true
				}
			}
			totalFetched += fetchedCount

			// 延迟避免频率限制
			if i < len(timeRanges)-1 {
				if !sleepWithContext(ctx, 2*time.Second) {
					break
				}
			}
		}
		fmt.Printf("  ✅ FOFA分时间段查询完成: 共%d个时间段，获取%d条数据\n", len(timeRanges), totalFetched)
	}

	// 转换为结果格式
	for domain, subs := range subdomainsMap {
		for sub := range subs {
			results[domain] = append(results[domain], sub)
		}
	}

	totalSubs := 0
	for _, subs := range results {
		totalSubs += len(subs)
	}

	fmt.Printf("✅ FOFA批量收集完成: %d个唯一子域名\n", totalSubs)

	return results, nil
}

// fofaGetTotalCount 获取FOFA查询的总数据量
func (s *SubdomainCollector) fofaGetTotalCount(client *http.Client, email, apiKey, query string) (int, error) {
	return s.fofaGetTotalCountContext(context.Background(), client, email, apiKey, query)
}

func (s *SubdomainCollector) fofaGetTotalCountContext(ctx context.Context, client *http.Client, email, apiKey, query string) (int, error) {
	queryBase64 := base64.StdEncoding.EncodeToString([]byte(query))
	url := fmt.Sprintf("https://fofa.info/api/v1/search/all?email=%s&key=%s&qbase64=%s&fields=host&size=1&page=1",
		email, apiKey, queryBase64)

	req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if reqErr != nil {
		return 0, reqErr
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	type FofaResponse struct {
		Error  bool   `json:"error"`
		ErrMsg string `json:"errmsg"`
		Size   int    `json:"size"`
	}

	var fofaResp FofaResponse
	if err := json.NewDecoder(resp.Body).Decode(&fofaResp); err != nil {
		return 0, err
	}

	if fofaResp.Error {
		return 0, fmt.Errorf("FOFA错误: %s", fofaResp.ErrMsg)
	}

	return fofaResp.Size, nil
}

// fofaGenerateTimeRanges 动态生成FOFA时间段（根据数据量自动调整）
func (s *SubdomainCollector) fofaGenerateTimeRanges(client *http.Client, email, apiKey, baseQuery string, totalCount int) []FOFATimeRange {
	return s.fofaGenerateTimeRangesContext(context.Background(), client, email, apiKey, baseQuery, totalCount)
}

func (s *SubdomainCollector) fofaGenerateTimeRangesContext(ctx context.Context, client *http.Client, email, apiKey, baseQuery string, totalCount int) []FOFATimeRange {
	currentYear := time.Now().Year()
	var ranges []FOFATimeRange

	// 预定义的时间段边界（从新到旧）
	yearBoundaries := []int{
		currentYear,
		currentYear - 1,
		currentYear - 2,
		2022,
		2020,
		2018,
		2015,
		2010,
		2005,
		2000,
	}

	// 去重并排序
	seen := make(map[int]bool)
	var sortedYears []int
	for _, y := range yearBoundaries {
		if !seen[y] && y <= currentYear {
			seen[y] = true
			sortedYears = append(sortedYears, y)
		}
	}

	// 从新到旧生成时间段
	for i := 0; i < len(sortedYears)-1; i++ {
		endYear := sortedYears[i]
		startYear := sortedYears[i+1]

		// 查询该时间段的数据量
		timeQuery := fmt.Sprintf(`%s && after="%d-01-01" && before="%d-12-31"`, baseQuery, startYear, endYear)
		count, err := s.fofaGetTotalCountContext(ctx, client, email, apiKey, timeQuery)
		if err != nil {
			fmt.Printf("    ⚠️ 查询时间段 %d-%d 数据量失败: %v\n", startYear, endYear, err)
			continue
		}

		if count == 0 {
			continue
		}

		fmt.Printf("    📊 时间段 %d-%d: %d 条数据\n", startYear, endYear, count)

		// 如果数据量超过10000，需要进一步细分
		if count > 10000 {
			// 按年细分
			subRanges := s.fofaSplitTimeRangeContext(ctx, client, email, apiKey, baseQuery, startYear, endYear)
			ranges = append(ranges, subRanges...)
		} else if count > 0 {
			ranges = append(ranges, FOFATimeRange{
				Start: fmt.Sprintf("%d-01-01", startYear),
				End:   fmt.Sprintf("%d-12-31", endYear),
				Label: fmt.Sprintf("%d-%d年", startYear, endYear),
			})
		}

		if !sleepWithContext(ctx, 500*time.Millisecond) {
			break
		} // 避免频率限制
	}

	// 添加2000年之前的数据
	oldQuery := fmt.Sprintf(`%s && before="2000-01-01"`, baseQuery)
	oldCount, _ := s.fofaGetTotalCountContext(ctx, client, email, apiKey, oldQuery)
	if oldCount > 0 {
		ranges = append(ranges, FOFATimeRange{
			Start: "1990-01-01",
			End:   "1999-12-31",
			Label: "2000年前",
		})
	}

	// 如果没有生成任何时间段，返回一个全时间段
	if len(ranges) == 0 {
		ranges = append(ranges, FOFATimeRange{
			Start: "2000-01-01",
			End:   fmt.Sprintf("%d-12-31", currentYear),
			Label: "全部时间",
		})
	}

	return ranges
}

// fofaSplitTimeRange 将大时间段细分为更小的时间段
func (s *SubdomainCollector) fofaSplitTimeRange(client *http.Client, email, apiKey, baseQuery string, startYear, endYear int) []FOFATimeRange {
	return s.fofaSplitTimeRangeContext(context.Background(), client, email, apiKey, baseQuery, startYear, endYear)
}

func (s *SubdomainCollector) fofaSplitTimeRangeContext(ctx context.Context, client *http.Client, email, apiKey, baseQuery string, startYear, endYear int) []FOFATimeRange {
	var ranges []FOFATimeRange

	for year := endYear; year >= startYear; year-- {
		// 查询单年数据量
		yearQuery := fmt.Sprintf(`%s && after="%d-01-01" && before="%d-12-31"`, baseQuery, year, year)
		count, err := s.fofaGetTotalCountContext(ctx, client, email, apiKey, yearQuery)
		if err != nil || count == 0 {
			continue
		}

		// 如果单年数据量超过10000，按季度/月份细分
		if count > 10000 {
			// 按季度细分
			quarters := []struct {
				start string
				end   string
				label string
			}{
				{fmt.Sprintf("%d-01-01", year), fmt.Sprintf("%d-03-31", year), fmt.Sprintf("%dQ1", year)},
				{fmt.Sprintf("%d-04-01", year), fmt.Sprintf("%d-06-30", year), fmt.Sprintf("%dQ2", year)},
				{fmt.Sprintf("%d-07-01", year), fmt.Sprintf("%d-09-30", year), fmt.Sprintf("%dQ3", year)},
				{fmt.Sprintf("%d-10-01", year), fmt.Sprintf("%d-12-31", year), fmt.Sprintf("%dQ4", year)},
			}

			for _, q := range quarters {
				qQuery := fmt.Sprintf(`%s && after="%s" && before="%s"`, baseQuery, q.start, q.end)
				qCount, _ := s.fofaGetTotalCountContext(ctx, client, email, apiKey, qQuery)
				if qCount > 0 {
					// 如果季度数据量仍超过10000，按月细分
					if qCount > 10000 {
						monthRanges := s.fofaSplitByMonthContext(ctx, client, email, apiKey, baseQuery, q.start, q.end, year)
						ranges = append(ranges, monthRanges...)
					} else {
						ranges = append(ranges, FOFATimeRange{
							Start: q.start,
							End:   q.end,
							Label: q.label,
						})
					}
				}
				if !sleepWithContext(ctx, 300*time.Millisecond) {
					break
				}
			}
		} else {
			ranges = append(ranges, FOFATimeRange{
				Start: fmt.Sprintf("%d-01-01", year),
				End:   fmt.Sprintf("%d-12-31", year),
				Label: fmt.Sprintf("%d年", year),
			})
		}

		if !sleepWithContext(ctx, 300*time.Millisecond) {
			break
		}
	}

	return ranges
}

// fofaSplitByMonth 按月份细分时间段
func (s *SubdomainCollector) fofaSplitByMonth(client *http.Client, email, apiKey, baseQuery, startDate, endDate string, year int) []FOFATimeRange {
	return s.fofaSplitByMonthContext(context.Background(), client, email, apiKey, baseQuery, startDate, endDate, year)
}

func (s *SubdomainCollector) fofaSplitByMonthContext(ctx context.Context, client *http.Client, email, apiKey, baseQuery, startDate, endDate string, year int) []FOFATimeRange {
	var ranges []FOFATimeRange

	// 解析开始和结束月份
	startMonth := 1
	endMonth := 12
	if len(startDate) >= 7 {
		fmt.Sscanf(startDate[5:7], "%d", &startMonth)
	}
	if len(endDate) >= 7 {
		fmt.Sscanf(endDate[5:7], "%d", &endMonth)
	}

	for month := startMonth; month <= endMonth; month++ {
		if ctx.Err() != nil {
			break
		}
		// 计算月份的最后一天
		lastDay := 31
		switch month {
		case 4, 6, 9, 11:
			lastDay = 30
		case 2:
			if year%4 == 0 && (year%100 != 0 || year%400 == 0) {
				lastDay = 29
			} else {
				lastDay = 28
			}
		}

		monthStart := fmt.Sprintf("%d-%02d-01", year, month)
		monthEnd := fmt.Sprintf("%d-%02d-%02d", year, month, lastDay)

		ranges = append(ranges, FOFATimeRange{
			Start: monthStart,
			End:   monthEnd,
			Label: fmt.Sprintf("%d年%d月", year, month),
		})
	}

	return ranges
}

// fofaFetchWithQuery 使用指定查询获取FOFA数据
func (s *SubdomainCollector) fofaFetchWithQuery(client *http.Client, email, apiKey, query string, domains []string) (map[string]map[string]bool, int) {
	return s.fofaFetchWithQueryContext(context.Background(), client, email, apiKey, query, domains)
}

func (s *SubdomainCollector) fofaFetchWithQueryContext(ctx context.Context, client *http.Client, email, apiKey, query string, domains []string) (map[string]map[string]bool, int) {
	queryBase64 := base64.StdEncoding.EncodeToString([]byte(query))
	subdomainsMap := make(map[string]map[string]bool)
	for _, domain := range domains {
		subdomainsMap[domain] = make(map[string]bool)
	}

	pageSize := 10000
	totalFetched := 0

	// 最多查询10页（10万条数据）
	for page := 1; page <= 10; page++ {
		if ctx.Err() != nil {
			break
		}
		if page > 1 {
			if !sleepWithContext(ctx, 1500*time.Millisecond) {
				break
			}
		}

		url := fmt.Sprintf("https://fofa.info/api/v1/search/all?email=%s&key=%s&qbase64=%s&fields=host&size=%d&page=%d",
			email, apiKey, queryBase64, pageSize, page)

		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if reqErr != nil {
			fmt.Printf("      ⚠️ FOFA第%d页请求创建失败: %v\n", page, reqErr)
			break
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Printf("      ⚠️ FOFA第%d页请求失败: %v\n", page, err)
			break
		}

		if resp.StatusCode == 429 {
			resp.Body.Close()
			fmt.Printf("      ⏱️ FOFA触发频率限制，停止当前时间段查询\n")
			break
		}

		if resp.StatusCode != 200 {
			resp.Body.Close()
			fmt.Printf("      ⚠️ FOFA第%d页返回状态码: %d\n", page, resp.StatusCode)
			break
		}

		type FofaResponse struct {
			Error   bool          `json:"error"`
			ErrMsg  string        `json:"errmsg"`
			Size    int           `json:"size"`
			Results []interface{} `json:"results"`
		}

		var fofaResp FofaResponse
		if err := json.NewDecoder(resp.Body).Decode(&fofaResp); err != nil {
			resp.Body.Close()
			fmt.Printf("      ⚠️ FOFA第%d页解析失败: %v\n", page, err)
			break
		}
		resp.Body.Close()

		if fofaResp.Error {
			if strings.Contains(fofaResp.ErrMsg, "积分") || strings.Contains(fofaResp.ErrMsg, "F币") {
				fmt.Printf("      💰 FOFA积分不足: %s\n", fofaResp.ErrMsg)
				break
			}
			fmt.Printf("      ⚠️ FOFA API错误: %s\n", fofaResp.ErrMsg)
			break
		}

		if len(fofaResp.Results) == 0 {
			break
		}

		// 提取子域名（清理并验证域名）
		pageSubCount := 0
		for _, result := range fofaResp.Results {
			if resultArray, ok := result.([]interface{}); ok {
				if len(resultArray) > 0 {
					if host, ok := resultArray[0].(string); ok && host != "" {
						extracted := extractDomain(host)
						cleanedDomain := cleanDomainString(extracted)
						for _, rootDomain := range domains {
							if cleanedDomain != "" && isValidSubdomain(cleanedDomain, rootDomain) {
								if !subdomainsMap[rootDomain][cleanedDomain] {
									subdomainsMap[rootDomain][cleanedDomain] = true
									pageSubCount++
								}
								break
							}
						}
					}
				}
			}
		}

		totalFetched += len(fofaResp.Results)
		fmt.Printf("      📄 第%d页: %d条数据，新增%d个子域名\n", page, len(fofaResp.Results), pageSubCount)

		// 如果返回数据少于pageSize，说明已经没有更多数据
		if len(fofaResp.Results) < pageSize {
			break
		}

		// 如果已获取足够数据
		if page*pageSize >= fofaResp.Size {
			break
		}
	}

	return subdomainsMap, totalFetched
}

// fetchFromHunterBatch 从Hunter批量获取子域名（使用联合查询 + 智能退避）
func (s *SubdomainCollector) fetchFromHunterBatch(domains []string) (map[string][]string, error) {
	return s.fetchFromHunterBatchContext(context.Background(), domains)
}

func (s *SubdomainCollector) fetchFromHunterBatchContext(ctx context.Context, domains []string) (map[string][]string, error) {
	fmt.Printf("🔍 Hunter批量查询: %d个域名\n", len(domains))

	if len(domains) == 0 {
		return map[string][]string{}, nil
	}

	// 从全局配置获取API密钥
	apiKeys := s.getAPIKeys()
	apiKey := apiKeys["hunter_key"]

	if apiKey == "" {
		fmt.Printf("  ⚠️ Hunter API Key 未配置，跳过\n")
		return nil, nil
	}

	fmt.Printf("  ✅ Hunter API Key 已配置，开始联合查询...\n")

	// 构建联合查询: domain.suffix="a.com" || domain.suffix="b.com"
	var queryParts []string
	for _, domain := range domains {
		queryParts = append(queryParts, fmt.Sprintf(`domain.suffix="%s"`, domain))
	}
	unionQuery := strings.Join(queryParts, " || ")
	encodedQuery := base64.StdEncoding.EncodeToString([]byte(unionQuery))

	fmt.Printf("  🔗 联合查询: %s\n", unionQuery)

	// 结果映射
	results := make(map[string][]string)
	subdomainsMap := make(map[string]map[string]bool)
	for _, domain := range domains {
		results[domain] = []string{}
		subdomainsMap[domain] = make(map[string]bool)
	}

	// 配置参数
	pageSize := 100
	maxPages := 30 // 限制最大页数，避免积分耗尽
	baseDelay := 1500 * time.Millisecond

	// 复用HTTP客户端
	pool := getHTTPClientPool()
	client := pool.GetClient("Hunter", 30*time.Second)

	totalItems := 0
	totalCount := 0
	consecutiveErrors := 0
	maxConsecutiveErrors := 3

	for page := 1; page <= maxPages; page++ {
		if err := ctx.Err(); err != nil {
			break
		}
		// 页间延迟
		if page > 1 {
			delay := baseDelay + time.Duration(page*100)*time.Millisecond
			if !sleepWithContext(ctx, delay) {
				break
			}
		}

		apiURL := fmt.Sprintf("https://hunter.qianxin.com/openApi/search?api-key=%s&search=%s&page=%d&page_size=%d",
			apiKey, encodedQuery, page, pageSize)

		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
		if reqErr != nil {
			fmt.Printf("    ⚠️ Hunter第%d页请求创建失败: %v\n", page, reqErr)
			break
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Printf("    ⚠️ Hunter第%d页请求失败: %v\n", page, err)
			consecutiveErrors++
			if consecutiveErrors >= maxConsecutiveErrors {
				fmt.Printf("    🛑 连续%d次请求失败，停止Hunter查询\n", consecutiveErrors)
				break
			}
			continue
		}

		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			resp.Body.Close()
			fmt.Printf("    ❌ Hunter认证失败，API Key无效\n")
			break
		}

		if resp.StatusCode == 429 {
			resp.Body.Close()
			fmt.Printf("    ⏱️ Hunter触发频率限制(429)，停止查询\n")
			break
		}

		if resp.StatusCode != 200 {
			resp.Body.Close()
			fmt.Printf("    ⚠️ Hunter第%d页返回状态码: %d\n", page, resp.StatusCode)
			consecutiveErrors++
			if consecutiveErrors >= maxConsecutiveErrors {
				break
			}
			continue
		}

		type HunterResponse struct {
			Code int `json:"code"`
			Data struct {
				Arr []struct {
					URL    string `json:"url"`
					Domain string `json:"domain"`
				} `json:"arr"`
				Total int `json:"total"`
			} `json:"data"`
			Message string `json:"message"`
		}

		var hunterResp HunterResponse
		if err := json.NewDecoder(resp.Body).Decode(&hunterResp); err != nil {
			resp.Body.Close()
			fmt.Printf("    ⚠️ Hunter第%d页解析失败: %v\n", page, err)
			consecutiveErrors++
			if consecutiveErrors >= maxConsecutiveErrors {
				break
			}
			continue
		}
		resp.Body.Close()

		// 检测API错误消息
		if hunterResp.Code != 200 {
			errMsg := hunterResp.Message
			if strings.Contains(errMsg, "积分") || strings.Contains(errMsg, "用完") {
				fmt.Printf("    💰 Hunter积分已耗尽: %s，停止查询\n", errMsg)
				break
			}
			if strings.Contains(errMsg, "请求太多") || strings.Contains(errMsg, "稍后") {
				fmt.Printf("    ⏱️ Hunter请求过于频繁: %s，停止查询\n", errMsg)
				break
			}
			fmt.Printf("    ⚠️ Hunter第%d页API错误: %s\n", page, errMsg)
			consecutiveErrors++
			if consecutiveErrors >= maxConsecutiveErrors {
				break
			}
			continue
		}

		// 重置连续错误计数
		consecutiveErrors = 0

		// 提取子域名（清理并验证域名）
		pageSubCount := 0
		for _, item := range hunterResp.Data.Arr {
			if item.Domain != "" {
				extracted := extractDomain(item.Domain)
				cleanedDomain := cleanDomainString(extracted)
				for _, rootDomain := range domains {
					if cleanedDomain != "" && isValidSubdomain(cleanedDomain, rootDomain) {
						if !subdomainsMap[rootDomain][cleanedDomain] {
							subdomainsMap[rootDomain][cleanedDomain] = true
							pageSubCount++
						}
						break
					}
				}
			}
			if item.URL != "" {
				extracted := extractDomain(item.URL)
				cleanedDomain := cleanDomainString(extracted)
				for _, rootDomain := range domains {
					if cleanedDomain != "" && isValidSubdomain(cleanedDomain, rootDomain) {
						if !subdomainsMap[rootDomain][cleanedDomain] {
							subdomainsMap[rootDomain][cleanedDomain] = true
							pageSubCount++
						}
						break
					}
				}
			}
		}

		totalItems += len(hunterResp.Data.Arr)
		if hunterResp.Data.Total > totalCount {
			totalCount = hunterResp.Data.Total
		}

		// 计算当前累计子域名数
		currentTotal := 0
		for _, subs := range subdomainsMap {
			currentTotal += len(subs)
		}

		fmt.Printf("    📄 Hunter第%d页: 返回%d条，新增%d个子域名 (累计%d个)\n",
			page, len(hunterResp.Data.Arr), pageSubCount, currentTotal)

		// 如果没有数据，停止
		if len(hunterResp.Data.Arr) == 0 {
			fmt.Printf("    ✅ Hunter数据已全部获取\n")
			break
		}

		// 如果已获取足够数据
		if page*pageSize >= totalCount {
			fmt.Printf("    ✅ Hunter已获取全部%d条数据\n", totalCount)
			break
		}
	}

	// 转换为结果格式
	for domain, subs := range subdomainsMap {
		for sub := range subs {
			results[domain] = append(results[domain], sub)
		}
	}

	totalSubs := 0
	for _, subs := range results {
		totalSubs += len(subs)
	}

	fmt.Printf("✅ Hunter批量收集完成: %d条数据，%d个唯一子域名 (总数: %d)\n",
		totalItems, totalSubs, totalCount)

	return results, nil
}

// fetchFromShodanBatch 从Shodan批量获取子域名（使用联合查询）
func (s *SubdomainCollector) fetchFromShodanBatch(domains []string) (map[string][]string, error) {
	return s.fetchFromShodanBatchContext(context.Background(), domains)
}

func (s *SubdomainCollector) fetchFromShodanBatchContext(ctx context.Context, domains []string) (map[string][]string, error) {
	fmt.Printf("🔍 Shodan批量查询: %d个域名\n", len(domains))

	if len(domains) == 0 {
		return map[string][]string{}, nil
	}

	// 从全局配置获取API密钥
	apiKeys := s.getAPIKeys()
	apiKey := apiKeys["shodan_key"]

	if apiKey == "" {
		fmt.Printf("  ⚠️ Shodan API Key 未配置，跳过\n")
		return nil, nil
	}

	fmt.Printf("  ✅ Shodan API Key 已配置，开始批量联合查询...\n")

	// 构建联合查询: hostname:a.com OR hostname:b.com OR hostname:c.com
	var queryParts []string
	for _, domain := range domains {
		queryParts = append(queryParts, fmt.Sprintf("hostname:%s", domain))
	}
	unionQuery := strings.Join(queryParts, " OR ")

	fmt.Printf("  🔗 联合查询: %s\n", unionQuery)

	// 结果映射: domain -> subdomains
	results := make(map[string][]string)
	for _, domain := range domains {
		results[domain] = []string{}
	}

	subdomainsMap := make(map[string]map[string]bool)
	for _, domain := range domains {
		subdomainsMap[domain] = make(map[string]bool)
	}

	// Shodan API URL
	url := fmt.Sprintf("https://api.shodan.io/shodan/host/search?key=%s&query=%s", apiKey, unionQuery)

	pool := getHTTPClientPool()
	client := pool.GetClient("Shodan", 30*time.Second)

	req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if reqErr != nil {
		return nil, fmt.Errorf("创建请求失败: %v", reqErr)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求失败: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		fmt.Printf("  ⚠️ Shodan认证失败，API Key无效\n")
		return nil, nil
	}

	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("返回状态码%d: %s", resp.StatusCode, string(body))
	}

	// 解析Shodan响应
	type ShodanResponse struct {
		Matches []struct {
			Hostnames []string `json:"hostnames"`
			Domains   []string `json:"domains"`
		} `json:"matches"`
		Total int `json:"total"`
	}

	var shodanResp ShodanResponse
	if err := json.NewDecoder(resp.Body).Decode(&shodanResp); err != nil {
		return nil, fmt.Errorf("解析响应失败: %v", err)
	}

	// 提取子域名并分组（清理并验证域名）
	for _, match := range shodanResp.Matches {
		// 从hostnames字段提取
		for _, hostname := range match.Hostnames {
			extracted := extractDomain(hostname)
			cleanedDomain := cleanDomainString(extracted)
			for _, rootDomain := range domains {
				if cleanedDomain != "" && isValidSubdomain(cleanedDomain, rootDomain) {
					subdomainsMap[rootDomain][cleanedDomain] = true
					break
				}
			}
		}
		// 从domains字段提取
		for _, domain := range match.Domains {
			extracted := extractDomain(domain)
			cleanedDomain := cleanDomainString(extracted)
			for _, rootDomain := range domains {
				if cleanedDomain != "" && isValidSubdomain(cleanedDomain, rootDomain) {
					subdomainsMap[rootDomain][cleanedDomain] = true
					break
				}
			}
		}
	}

	// 转换为结果格式
	for domain, subs := range subdomainsMap {
		for sub := range subs {
			results[domain] = append(results[domain], sub)
		}
	}

	totalSubs := 0
	for _, subs := range results {
		totalSubs += len(subs)
	}

	fmt.Printf("✅ Shodan批量收集完成: %d条匹配，%d个唯一子域名 (总数: %d)\n",
		len(shodanResp.Matches), totalSubs, shodanResp.Total)

	return results, nil
}

// fetchFromZoomEyeBatch 从ZoomEye批量获取子域名（使用联合查询）
func (s *SubdomainCollector) fetchFromZoomEyeBatch(domains []string) (map[string][]string, error) {
	return s.fetchFromZoomEyeBatchContext(context.Background(), domains)
}

func (s *SubdomainCollector) fetchFromZoomEyeBatchContext(ctx context.Context, domains []string) (map[string][]string, error) {
	fmt.Printf("🔍 ZoomEye批量查询: %d个域名\n", len(domains))

	if len(domains) == 0 {
		return map[string][]string{}, nil
	}

	// 从全局配置获取API密钥
	apiKeys := s.getAPIKeys()
	apiKey := apiKeys["zoomeye_key"]

	if apiKey == "" {
		fmt.Printf("  ⚠️ ZoomEye API Key 未配置，跳过\n")
		return nil, nil
	}

	fmt.Printf("  ✅ ZoomEye API Key 已配置，开始批量联合查询...\n")

	// 构建联合查询: site:a.com OR site:b.com OR site:c.com
	var queryParts []string
	for _, domain := range domains {
		queryParts = append(queryParts, fmt.Sprintf("site:%s", domain))
	}
	unionQuery := strings.Join(queryParts, " OR ")

	fmt.Printf("  🔗 联合查询: %s\n", unionQuery)

	// 结果映射: domain -> subdomains
	results := make(map[string][]string)
	for _, domain := range domains {
		results[domain] = []string{}
	}

	subdomainsMap := make(map[string]map[string]bool)
	for _, domain := range domains {
		subdomainsMap[domain] = make(map[string]bool)
	}

	// ZoomEye API URL (使用web搜索接口)
	url := fmt.Sprintf("https://api.zoomeye.org/web/search?query=%s&page=1", unionQuery)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("创建请求失败: %v", err)
	}

	req.Header.Set("API-KEY", apiKey)

	pool := getHTTPClientPool()
	client := pool.GetClient("ZoomEye", 30*time.Second)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求失败: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		fmt.Printf("  ⚠️ ZoomEye认证失败，API Key无效\n")
		return nil, nil
	}

	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("返回状态码%d: %s", resp.StatusCode, string(body))
	}

	// 解析ZoomEye响应
	type ZoomEyeResponse struct {
		Matches []struct {
			Site   string `json:"site"`
			Domain string `json:"domain"`
		} `json:"matches"`
		Total int `json:"total"`
	}

	var zoomeyeResp ZoomEyeResponse
	if err := json.NewDecoder(resp.Body).Decode(&zoomeyeResp); err != nil {
		return nil, fmt.Errorf("解析响应失败: %v", err)
	}

	// 提取子域名并分组（清理并验证域名）
	for _, match := range zoomeyeResp.Matches {
		// 从site字段提取
		if match.Site != "" {
			extracted := extractDomain(match.Site)
			cleanedDomain := cleanDomainString(extracted)
			for _, rootDomain := range domains {
				if cleanedDomain != "" && isValidSubdomain(cleanedDomain, rootDomain) {
					subdomainsMap[rootDomain][cleanedDomain] = true
					break
				}
			}
		}
		// 从domain字段提取
		if match.Domain != "" {
			extracted := extractDomain(match.Domain)
			cleanedDomain := cleanDomainString(extracted)
			for _, rootDomain := range domains {
				if cleanedDomain != "" && isValidSubdomain(cleanedDomain, rootDomain) {
					subdomainsMap[rootDomain][cleanedDomain] = true
					break
				}
			}
		}
	}

	// 转换为结果格式
	for domain, subs := range subdomainsMap {
		for sub := range subs {
			results[domain] = append(results[domain], sub)
		}
	}

	totalSubs := 0
	for _, subs := range results {
		totalSubs += len(subs)
	}

	fmt.Printf("✅ ZoomEye批量收集完成: %d条匹配，%d个唯一子域名 (总数: %d)\n",
		len(zoomeyeResp.Matches), totalSubs, zoomeyeResp.Total)

	return results, nil
}

// CrtShResponse crt.sh API响应结构
type CrtShResponse struct {
	IssuerCaID     int    `json:"issuer_ca_id"`
	IssuerName     string `json:"issuer_name"`
	CommonName     string `json:"common_name"`
	NameValue      string `json:"name_value"`
	ID             int64  `json:"id"`
	EntryTimestamp string `json:"entry_timestamp"`
	NotBefore      string `json:"not_before"`
	NotAfter       string `json:"not_after"`
	SerialNumber   string `json:"serial_number"`
}

// fetchFromSource 从不同来源获取子域名（带缓存）
func (s *SubdomainCollector) fetchFromSource(domain, source string) ([]string, error) {
	return s.fetchFromSourceContext(context.Background(), domain, source)
}

func (s *SubdomainCollector) fetchFromSourceContext(ctx context.Context, domain, source string) ([]string, error) {
	// 先检查缓存
	cache := getSubdomainCache()
	if cached, found := cache.Get(domain, source); found {
		fmt.Printf("💾 [%s] 使用缓存数据 (%d 个子域名)\n", source, len(cached))
		return cached, nil
	}

	// 缓存未命中,从源获取
	var subdomains []string
	var err error

	switch source {
	case "SubdomainCollectionEngine":
		subdomains, err = s.fetchFromCrtShContext(ctx, domain)
	case "ArchiveOrg":
		subdomains, err = s.fetchFromArchiveOrgContext(ctx, domain)
	case "SubdomainEnumerationTool":
		subdomains, err = s.fetchFromDNSEnum(domain)
	case "FOFA":
		subdomains, err = s.fetchFromFOFAContext(ctx, domain)
	case "SearchEngines":
		subdomains, err = s.fetchFromSearchEnginesContext(ctx, domain)
	case "DNSHistory":
		subdomains, err = s.fetchFromDNSHistoryContext(ctx, domain)
	case "Hunter":
		subdomains, err = s.fetchFromHunterContext(ctx, domain)
	case "Shodan":
		subdomains, err = s.fetchFromShodanContext(ctx, domain)
	case "Censys":
		subdomains, err = s.fetchFromCensysContext(ctx, domain)
	case "SecurityTrails":
		subdomains, err = s.fetchFromSecurityTrailsContext(ctx, domain)
	case "VirusTotal":
		subdomains, err = s.fetchFromVirusTotalContext(ctx, domain)
	case "ZoomEye":
		subdomains, err = s.fetchFromZoomEyeContext(ctx, domain)
	case "AlienVault":
		subdomains, err = s.fetchFromAlienVaultContext(ctx, domain)
	case "RapidDNS":
		subdomains, err = s.fetchFromRapidDNSContext(ctx, domain)
	case "HackerTarget":
		subdomains, err = s.fetchFromHackerTargetContext(ctx, domain)
	case "ThreatMiner":
		subdomains, err = s.fetchFromThreatMinerContext(ctx, domain)
	case "CertSpotter":
		subdomains, err = s.fetchFromCertSpotterContext(ctx, domain)
	case "URLScan":
		subdomains, err = s.fetchFromURLScanContext(ctx, domain)
	default:
		return nil, fmt.Errorf("未知子域名来源: %s", source)
	}

	// 如果成功获取,存入缓存
	if err == nil && subdomains != nil && len(subdomains) > 0 {
		cache.Set(domain, source, subdomains)
	}

	return subdomains, err
}

// fetchFromArchiveOrg 从 Archive.org (Wayback Machine) 获取子域名（带重试机制）
func (s *SubdomainCollector) fetchFromArchiveOrg(domain string) ([]string, error) {
	return s.fetchFromArchiveOrgContext(context.Background(), domain)
}

func (s *SubdomainCollector) fetchFromArchiveOrgContext(ctx context.Context, domain string) ([]string, error) {
	fmt.Printf("🔍 Archive.org (Wayback Machine): %s\n", domain)

	subdomains := make(map[string]bool)
	cdxURL := fmt.Sprintf("http://web.archive.org/cdx/search/cdx?url=*.%s/*&matchType=domain&fl=original&collapse=urlkey&output=json", domain)

	config := getRetryConfig("ArchiveOrg")
	resp, err := httpGetWithRetryContext(ctx, cdxURL, "ArchiveOrg", config)
	if err != nil {
		return nil, fmt.Errorf("请求失败: %v", err)
	}
	defer resp.Body.Close()

	var results [][]string
	if err := json.NewDecoder(resp.Body).Decode(&results); err != nil {
		return nil, fmt.Errorf("解析响应失败: %v", err)
	}

	for i, row := range results {
		if i == 0 || len(row) == 0 {
			continue
		}

		originalURL := row[0]
		extractedDomain := extractDomain(originalURL)

		// 清理并验证域名
		cleanSubdomain := cleanDomainString(extractedDomain)
		if cleanSubdomain != "" && isValidSubdomain(cleanSubdomain, domain) {
			subdomains[cleanSubdomain] = true
		}
	}

	var list []string
	for sub := range subdomains {
		list = append(list, sub)
	}

	fmt.Printf("✅ Archive.org: 发现 %d 个子域名（从 %d 条历史URL中提取）\n", len(list), len(results)-1)
	return list, nil
}

// fetchFromCrtSh 从crt.sh获取子域名（带重试机制）
func (s *SubdomainCollector) fetchFromCrtSh(domain string) ([]string, error) {
	return s.fetchFromCrtShContext(context.Background(), domain)
}

func (s *SubdomainCollector) fetchFromCrtShContext(ctx context.Context, domain string) ([]string, error) {
	fmt.Printf("🔍 crt.sh证书透明度: %s\n", domain)

	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)
	config := getRetryConfig("crt.sh")

	resp, err := httpGetWithRetryContext(ctx, url, "crt.sh", config)
	if err != nil {
		return nil, fmt.Errorf("crt.sh请求失败: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %v", err)
	}

	var crtResults []CrtShResponse
	if err := json.Unmarshal(body, &crtResults); err != nil {
		return nil, fmt.Errorf("解析响应失败: %v", err)
	}

	subdomains := make(map[string]bool)
	for _, cert := range crtResults {
		// CommonName - 使用统一的验证函数，过滤通配符域名
		cleanCommonName := cleanDomainString(cert.CommonName)
		if cleanCommonName != "" && isValidSubdomain(cleanCommonName, domain) {
			subdomains[cleanCommonName] = true
		}

		// NameValue 可能包含多个域名，用换行符、空格或逗号分隔
		// 先统一替换分隔符为换行符
		nameValue := cert.NameValue
		nameValue = strings.ReplaceAll(nameValue, " ", "\n")
		nameValue = strings.ReplaceAll(nameValue, ",", "\n")
		nameValue = strings.ReplaceAll(nameValue, ";", "\n")
		nameValue = strings.ReplaceAll(nameValue, "\r", "\n")

		names := strings.Split(nameValue, "\n")
		for _, name := range names {
			cleanName := cleanDomainString(name)
			// 使用统一的验证函数，过滤通配符域名
			if cleanName != "" && isValidSubdomain(cleanName, domain) {
				subdomains[cleanName] = true
			}
		}
	}

	var result []string
	for subdomain := range subdomains {
		result = append(result, subdomain)
	}

	fmt.Printf("✅ crt.sh: 发现 %d 个子域名\n", len(result))
	return result, nil
}

// fetchFromCertSpotter 从 CertSpotter 免费证书透明度接口获取子域名。
func (s *SubdomainCollector) fetchFromCertSpotter(domain string) ([]string, error) {
	return s.fetchFromCertSpotterContext(context.Background(), domain)
}

func (s *SubdomainCollector) fetchFromCertSpotterContext(ctx context.Context, domain string) ([]string, error) {
	fmt.Printf("🔍 CertSpotter证书透明度: %s\n", domain)
	apiURL := fmt.Sprintf("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names", domain)
	config := getRetryConfig("CertSpotter")
	resp, err := httpGetWithRetryContext(ctx, apiURL, "CertSpotter", config)
	if err != nil {
		return nil, fmt.Errorf("CertSpotter请求失败: %v", err)
	}
	defer resp.Body.Close()

	var rows []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil {
		return nil, fmt.Errorf("CertSpotter解析失败: %v", err)
	}

	subdomains := make(map[string]bool)
	for _, row := range rows {
		for _, name := range row.DNSNames {
			cleanName := cleanDomainString(name)
			if cleanName != "" && isValidSubdomain(cleanName, domain) {
				subdomains[cleanName] = true
			}
		}
	}
	result := make([]string, 0, len(subdomains))
	for sub := range subdomains {
		result = append(result, sub)
	}
	fmt.Printf("✅ CertSpotter: 发现 %d 个子域名\n", len(result))
	return result, nil
}

// fetchFromURLScan 从 urlscan.io 搜索索引提取已收录主机名。
func (s *SubdomainCollector) fetchFromURLScan(domain string) ([]string, error) {
	return s.fetchFromURLScanContext(context.Background(), domain)
}

func (s *SubdomainCollector) fetchFromURLScanContext(ctx context.Context, domain string) ([]string, error) {
	fmt.Printf("🔍 URLScan: %s\n", domain)
	apiURL := fmt.Sprintf("https://urlscan.io/api/v1/search/?q=domain:%s&size=100", domain)
	config := getRetryConfig("URLScan")
	resp, err := httpGetWithRetryContext(ctx, apiURL, "URLScan", config)
	if err != nil {
		return nil, fmt.Errorf("URLScan请求失败: %v", err)
	}
	defer resp.Body.Close()

	var payload struct {
		Results []struct {
			Page struct {
				Domain string `json:"domain"`
				URL    string `json:"url"`
			} `json:"page"`
			Task struct {
				Domain string `json:"domain"`
				URL    string `json:"url"`
			} `json:"task"`
		} `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, fmt.Errorf("URLScan解析失败: %v", err)
	}

	subdomains := make(map[string]bool)
	add := func(value string) {
		if value == "" {
			return
		}
		host := value
		if strings.Contains(value, "://") {
			host = extractDomain(value)
		}
		cleanHost := cleanDomainString(host)
		if cleanHost != "" && isValidSubdomain(cleanHost, domain) {
			subdomains[cleanHost] = true
		}
	}
	for _, row := range payload.Results {
		add(row.Page.Domain)
		add(row.Page.URL)
		add(row.Task.Domain)
		add(row.Task.URL)
	}
	result := make([]string, 0, len(subdomains))
	for sub := range subdomains {
		result = append(result, sub)
	}
	fmt.Printf("✅ URLScan: 发现 %d 个子域名\n", len(result))
	return result, nil
}

// fetchFromDNSEnum 使用DNS枚举获取子域名（使用自我成长的字典）
func (s *SubdomainCollector) fetchFromDNSEnum(domain string) ([]string, error) {
	if s.dict == nil {
		fmt.Printf("⚠️ DNS枚举字典未初始化，跳过枚举\n")
		return []string{}, nil
	}

	fmt.Printf("🔍 DNS枚举: 使用字典（%s）\n", s.dict.GetStats())

	// 从全局配置读取DNS枚举开关
	config := s.getDNSEnumerationConfig()

	if !config["enabled"].(bool) {
		// DNS枚举已禁用
		fmt.Printf("⚠️ DNS枚举功能已禁用（可在前端【信息收集-全局配置】中启用）\n")
		return []string{}, nil
	}

	// DNS枚举已启用，开始爆破
	concurrency := 100 // 默认并发数（高速模式）
	if config["concurrency"] != nil {
		if c, ok := config["concurrency"].(float64); ok {
			concurrency = int(c)
		}
	}

	timeout := 2 // 默认超时2秒
	if config["timeout"] != nil {
		if t, ok := config["timeout"].(float64); ok {
			timeout = int(t)
		}
	}

	fmt.Printf("🚀 DNS枚举已启用 | 并发=%d | 超时=%d秒\n", concurrency, timeout)
	return s.dict.EnumerateSubdomains(domain, concurrency)
}

// fetchFromFOFA 从FOFA获取子域名（直接调用批量查询，统一逻辑）
func (s *SubdomainCollector) fetchFromFOFA(domain string) ([]string, error) {
	return s.fetchFromFOFAContext(context.Background(), domain)
}

func (s *SubdomainCollector) fetchFromFOFAContext(ctx context.Context, domain string) ([]string, error) {
	// 直接调用批量查询函数，传入单个域名
	results, err := s.fetchFromFOFABatchContext(ctx, []string{domain})
	if err != nil {
		return nil, err
	}
	return results[domain], nil
}

// checkDNS 函数已移除，避免模拟数据

// fetchFromSearchEngines 从搜索引擎获取子域名
func (s *SubdomainCollector) fetchFromSearchEngines(domain string) ([]string, error) {
	return s.fetchFromSearchEnginesContext(context.Background(), domain)
}

func (s *SubdomainCollector) fetchFromSearchEnginesContext(ctx context.Context, domain string) ([]string, error) {
	fmt.Printf("🔍 搜索引擎子域名收集: %s\n", domain)

	var allSubdomains []string

	// Google搜索
	googleResults, err := s.searchGoogleContext(ctx, domain)
	if err != nil {
		fmt.Printf("⚠️ Google搜索失败: %v\n", err)
	} else {
		allSubdomains = append(allSubdomains, googleResults...)
	}

	// Bing搜索
	bingResults, err := s.searchBingContext(ctx, domain)
	if err != nil {
		fmt.Printf("⚠️ Bing搜索失败: %v\n", err)
	} else {
		allSubdomains = append(allSubdomains, bingResults...)
	}

	fmt.Printf("✅ 搜索引擎: 发现 %d 个子域名\n", len(allSubdomains))
	return allSubdomains, nil
}

// fetchFromDNSHistory 从DNS历史记录获取子域名（优化版：使用连接池）
func (s *SubdomainCollector) fetchFromDNSHistory(domain string) ([]string, error) {
	return s.fetchFromDNSHistoryContext(context.Background(), domain)
}

func (s *SubdomainCollector) fetchFromDNSHistoryContext(ctx context.Context, domain string) ([]string, error) {
	fmt.Printf("🔍 DNS历史记录查询: %s\n", domain)

	url := fmt.Sprintf("https://api.hackertarget.com/hostsearch/?q=%s", domain)

	// 使用连接池复用HTTP客户端
	pool := getHTTPClientPool()
	client := pool.GetClient("DNSHistory", 30*time.Second)

	req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if reqErr != nil {
		return []string{}, fmt.Errorf("创建DNS历史记录请求失败: %v", reqErr)
	}
	resp, err := client.Do(req)
	if err != nil {
		return []string{}, fmt.Errorf("DNS历史记录查询失败: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return []string{}, fmt.Errorf("读取DNS历史记录响应失败: %v", err)
	}

	// 使用map去重，避免重复添加
	subdomainsMap := make(map[string]bool)
	lines := strings.Split(string(body), "\n")
	for _, line := range lines {
		if strings.Contains(line, ",") {
			parts := strings.Split(line, ",")
			if len(parts) >= 1 {
				subdomain := strings.TrimSpace(parts[0])
				// 使用统一的域名验证函数
				if isValidSubdomain(subdomain, domain) {
					subdomainsMap[subdomain] = true
				}
			}
		}
	}

	// 转换为切片
	subdomains := make([]string, 0, len(subdomainsMap))
	for sub := range subdomainsMap {
		subdomains = append(subdomains, sub)
	}

	fmt.Printf("✅ DNS历史记录: 发现 %d 个子域名\n", len(subdomains))
	return subdomains, nil
}

// fetchFromHunter 从Hunter获取子域名（直接调用批量查询，统一逻辑）
func (s *SubdomainCollector) fetchFromHunter(domain string) ([]string, error) {
	return s.fetchFromHunterContext(context.Background(), domain)
}

func (s *SubdomainCollector) fetchFromHunterContext(ctx context.Context, domain string) ([]string, error) {
	// 直接调用批量查询函数，传入单个域名
	results, err := s.fetchFromHunterBatchContext(ctx, []string{domain})
	if err != nil {
		return nil, err
	}
	return results[domain], nil
}

// fetchFromShodan 从Shodan获取子域名（优化版：使用连接池）
func (s *SubdomainCollector) fetchFromShodan(domain string) ([]string, error) {
	return s.fetchFromShodanContext(context.Background(), domain)
}

func (s *SubdomainCollector) fetchFromShodanContext(ctx context.Context, domain string) ([]string, error) {
	fmt.Printf("🔍 Shodan网络空间测绘: %s\n", domain)

	// 从全局配置获取API密钥
	apiKeys := s.getAPIKeys()
	apiKey := apiKeys["shodan_key"]

	if apiKey == "" {
		fmt.Printf("  ⚠️ Shodan API Key 未配置，跳过\n")
		return nil, nil
	}

	fmt.Printf("  ✅ Shodan API Key 已配置，开始查询...\n")

	url := fmt.Sprintf("https://api.shodan.io/shodan/host/search?key=%s&query=hostname:%s", apiKey, domain)

	// 使用连接池复用HTTP客户端
	pool := getHTTPClientPool()
	client := pool.GetClient("Shodan", 30*time.Second)

	req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if reqErr != nil {
		return []string{}, fmt.Errorf("创建Shodan请求失败: %v", reqErr)
	}
	resp, err := client.Do(req)
	if err != nil {
		return []string{}, fmt.Errorf("Shodan查询失败: %v", err)
	}
	defer resp.Body.Close()

	// 简化处理，实际需要解析Shodan的JSON响应
	fmt.Printf("✅ Shodan: 发现 0 个子域名 (需要实现JSON解析)\n")
	return []string{}, nil
}

// searchGoogle 使用Google搜索子域名
func (s *SubdomainCollector) searchGoogle(domain string) ([]string, error) {
	return s.searchGoogleContext(context.Background(), domain)
}

func (s *SubdomainCollector) searchGoogleContext(ctx context.Context, domain string) ([]string, error) {
	query := fmt.Sprintf("site:%s", domain)
	url := fmt.Sprintf("https://www.google.com/search?q=%s&num=100", query)

	client, err := utils.CreateManagedHTTPClient(30*time.Second, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassSubdomain,
	})
	if err != nil {
		client = utils.NewFailingHTTPClient(30*time.Second, fmt.Errorf("Google搜索代理配置无效: %w", err))
	}
	req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if reqErr != nil {
		return []string{}, fmt.Errorf("创建Google搜索请求失败: %v", reqErr)
	}
	resp, err := client.Do(req)
	if err != nil {
		return []string{}, fmt.Errorf("Google搜索失败: %v", err)
	}
	defer resp.Body.Close()

	// 简化处理，实际需要解析HTML并提取子域名
	fmt.Printf("⚠️ Google搜索需要解析HTML，暂时返回空结果\n")
	return []string{}, nil
}

// searchBing 使用Bing搜索子域名
func (s *SubdomainCollector) searchBing(domain string) ([]string, error) {
	return s.searchBingContext(context.Background(), domain)
}

func (s *SubdomainCollector) searchBingContext(ctx context.Context, domain string) ([]string, error) {
	query := fmt.Sprintf("site:%s", domain)
	url := fmt.Sprintf("https://www.bing.com/search?q=%s&count=100", query)

	client, err := utils.CreateManagedHTTPClient(30*time.Second, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassSubdomain,
	})
	if err != nil {
		client = utils.NewFailingHTTPClient(30*time.Second, fmt.Errorf("Bing搜索代理配置无效: %w", err))
	}
	req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if reqErr != nil {
		return []string{}, fmt.Errorf("创建Bing搜索请求失败: %v", reqErr)
	}
	resp, err := client.Do(req)
	if err != nil {
		return []string{}, fmt.Errorf("Bing搜索失败: %v", err)
	}
	defer resp.Body.Close()

	// 简化处理，实际需要解析HTML并提取子域名
	fmt.Printf("⚠️ Bing搜索需要解析HTML，暂时返回空结果\n")
	return []string{}, nil
}

// getGlobalConfig 读取全局配置
func (s *SubdomainCollector) getGlobalConfig() (map[string]interface{}, error) {
	s.configOnce.Do(func() {
		// 检查配置文件是否存在
		if _, err := os.Stat(s.configPath); os.IsNotExist(err) {
			s.configCache = map[string]interface{}{}
			return
		}

		// 读取配置文件
		configData, err := ioutil.ReadFile(s.configPath)
		if err != nil {
			s.configErr = fmt.Errorf("读取配置文件失败: %v", err)
			return
		}

		// 解析JSON
		var config map[string]interface{}
		if err := json.Unmarshal(configData, &config); err != nil {
			s.configErr = fmt.Errorf("解析配置文件失败: %v", err)
			return
		}
		s.configCache = config
	})
	if s.configCache == nil {
		s.configCache = map[string]interface{}{}
	}
	return s.configCache, s.configErr
}

// getDNSEnumerationConfig 获取DNS枚举配置
func (s *SubdomainCollector) getDNSEnumerationConfig() map[string]interface{} {
	s.dnsCfgOnce.Do(func() {
		defaultConfig := map[string]interface{}{
			"enabled":     false,
			"concurrency": 100, // 默认100并发（高速模式）
			"timeout":     2,   // 默认2秒超时
		}

		config, err := s.getGlobalConfig()
		if err == nil {
			if infoGathering, ok := config["info_gathering"].(map[string]interface{}); ok {
				if dnsEnum, ok := infoGathering["dns_enumeration"].(map[string]interface{}); ok {
					// 合并默认配置和用户配置
					for k, v := range dnsEnum {
						defaultConfig[k] = v
					}
				}
			}
		}
		s.dnsCfg = defaultConfig
	})
	return s.dnsCfg
}

// getAPIKeys 从全局配置获取API密钥
func (s *SubdomainCollector) getAPIKeys() map[string]string {
	s.apiKeysOnce.Do(func() {
		config, err := s.getGlobalConfig()
		if err != nil {
			fmt.Printf("⚠️ 读取全局配置失败: %v\n", err)
			s.apiKeys = map[string]string{}
			return
		}

		apiKeys := map[string]string{}

		// 直接从根级别读取配置（适配当前配置文件结构）
		// FOFA配置
		if fofa, ok := config["fofa"].(map[string]interface{}); ok {
			if apiKey, ok := fofa["api_key"].(string); ok {
				apiKeys["fofa_key"] = apiKey
			}
			if email, ok := fofa["email"].(string); ok {
				apiKeys["fofa_email"] = email
			}
		}

		// Hunter配置
		if hunter, ok := config["hunter"].(map[string]interface{}); ok {
			if apiKey, ok := hunter["api_key"].(string); ok {
				apiKeys["hunter_key"] = apiKey
			}
		}

		// Shodan配置
		if shodan, ok := config["shodan"].(map[string]interface{}); ok {
			if apiKey, ok := shodan["api_key"].(string); ok {
				apiKeys["shodan_key"] = apiKey
			}
		}

		// Quark配置
		if quark, ok := config["quark"].(map[string]interface{}); ok {
			if apiKey, ok := quark["api_key"].(string); ok {
				apiKeys["quark_key"] = apiKey
			}
		}

		// 子域名数据源配置（根级别）
		if subdomainSources, ok := config["subdomain_sources"].(map[string]interface{}); ok {
			// Censys
			if censys, ok := subdomainSources["censys"].(map[string]interface{}); ok {
				if apiID, ok := censys["api_id"].(string); ok {
					apiKeys["censys_api_id"] = apiID
				}
				if apiSecret, ok := censys["api_secret"].(string); ok {
					apiKeys["censys_api_secret"] = apiSecret
				}
			}
			// SecurityTrails
			if st, ok := subdomainSources["securitytrails"].(map[string]interface{}); ok {
				if apiKey, ok := st["api_key"].(string); ok {
					apiKeys["securitytrails_key"] = apiKey
				}
			}
			// VirusTotal
			if vt, ok := subdomainSources["virustotal"].(map[string]interface{}); ok {
				if apiKey, ok := vt["api_key"].(string); ok {
					apiKeys["virustotal_key"] = apiKey
				}
			}
			// ZoomEye
			if ze, ok := subdomainSources["zoomeye"].(map[string]interface{}); ok {
				if apiKey, ok := ze["api_key"].(string); ok {
					apiKeys["zoomeye_key"] = apiKey
				}
			}
			// AlienVault
			if av, ok := subdomainSources["alienvault"].(map[string]interface{}); ok {
				if apiKey, ok := av["api_key"].(string); ok {
					apiKeys["alienvault_key"] = apiKey
				}
			}
		}

		// 兼容旧的 info_gathering 结构
		if infoGathering, ok := config["info_gathering"].(map[string]interface{}); ok {
			if fofa, ok := infoGathering["fofa"].(map[string]interface{}); ok {
				if apiKey, ok := fofa["api_key"].(string); ok && apiKeys["fofa_key"] == "" {
					apiKeys["fofa_key"] = apiKey
				}
				if email, ok := fofa["email"].(string); ok && apiKeys["fofa_email"] == "" {
					apiKeys["fofa_email"] = email
				}
			}
			if hunter, ok := infoGathering["hunter"].(map[string]interface{}); ok {
				if apiKey, ok := hunter["api_key"].(string); ok && apiKeys["hunter_key"] == "" {
					apiKeys["hunter_key"] = apiKey
				}
			}
		}

		s.apiKeys = apiKeys
	})
	if s.apiKeys == nil {
		return map[string]string{}
	}
	return s.apiKeys
}

// extractDomain 从URL或主机名中提取纯域名（优化版：减少字符串操作）
func extractDomain(input string) string {
	// 先清理空白字符
	input = strings.TrimSpace(input)

	// 移除协议前缀
	if strings.HasPrefix(input, "http://") {
		input = input[7:]
	} else if strings.HasPrefix(input, "https://") {
		input = input[8:]
	}

	// 移除端口号
	if idx := strings.IndexByte(input, ':'); idx != -1 {
		input = input[:idx]
	}

	// 移除路径
	if idx := strings.IndexByte(input, '/'); idx != -1 {
		input = input[:idx]
	}

	// 移除查询参数（防止 ?xxx 残留）
	if idx := strings.IndexByte(input, '?'); idx != -1 {
		input = input[:idx]
	}

	// 移除锚点（防止 #xxx 残留）
	if idx := strings.IndexByte(input, '#'); idx != -1 {
		input = input[:idx]
	}

	// 移除换行符和其他控制字符
	input = strings.ReplaceAll(input, "\n", "")
	input = strings.ReplaceAll(input, "\r", "")
	input = strings.ReplaceAll(input, "\t", "")

	// 最终清理
	input = strings.TrimSpace(input)

	// 验证域名格式：只允许字母、数字、点和连字符
	// 如果包含非法字符，返回空字符串
	for _, c := range input {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
			return ""
		}
	}

	return input
}

// isValidSubdomain 验证是否为有效子域名（统一的验证函数）
func isValidSubdomain(subdomain, rootDomain string) bool {
	return strings.HasSuffix(subdomain, "."+rootDomain) && subdomain != rootDomain && !strings.Contains(subdomain, "*")
}

// cleanDomainString 清理域名字符串，移除非法字符
func cleanDomainString(input string) string {
	// 清理空白字符
	input = strings.TrimSpace(input)
	if input == "" {
		return ""
	}

	// 移除换行符和其他控制字符
	input = strings.ReplaceAll(input, "\n", "")
	input = strings.ReplaceAll(input, "\r", "")
	input = strings.ReplaceAll(input, "\t", "")

	// 验证域名格式：只允许字母、数字、点、连字符和通配符(*)
	var result strings.Builder
	for _, c := range input {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '*' {
			result.WriteRune(c)
		}
	}

	return strings.ToLower(result.String())
}

// fetchFromCensys 从Censys获取子域名（证书透明度）
func (s *SubdomainCollector) fetchFromCensys(domain string) ([]string, error) {
	return s.fetchFromCensysContext(context.Background(), domain)
}

func (s *SubdomainCollector) fetchFromCensysContext(ctx context.Context, domain string) ([]string, error) {
	apiKeys := s.getAPIKeys()
	apiID, ok1 := apiKeys["censys_api_id"]
	apiSecret, ok2 := apiKeys["censys_api_secret"]
	if !ok1 || !ok2 || apiID == "" || apiSecret == "" {
		return nil, nil // 静默跳过未配置的数据源
	}

	url := "https://search.censys.io/api/v2/certificates/search"
	reqBody := fmt.Sprintf(`{"q":"names:%s","per_page":100}`, domain)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("创建Censys请求失败: %v", err)
	}

	req.SetBasicAuth(apiID, apiSecret)
	req.Header.Set("Content-Type", "application/json")

	client, err := utils.CreateManagedHTTPClient(30*time.Second, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassSubdomain,
	})
	if err != nil {
		client = utils.NewFailingHTTPClient(30*time.Second, fmt.Errorf("Censys代理配置无效: %w", err))
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Censys请求失败: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return nil, nil // 认证失败，静默跳过（API Key无效或未授权）
	}
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("Censys返回状态码%d: %s", resp.StatusCode, string(body))
	}

	var result struct {
		Result struct {
			Hits []struct {
				Names []string `json:"names"`
			} `json:"hits"`
		} `json:"result"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("解析Censys响应失败: %v", err)
	}

	subdomains := make(map[string]bool)
	for _, hit := range result.Result.Hits {
		for _, name := range hit.Names {
			// 清理并验证域名
			cleanName := cleanDomainString(name)
			if cleanName != "" && isValidSubdomain(cleanName, domain) {
				subdomains[cleanName] = true
			}
		}
	}

	var list []string
	for sub := range subdomains {
		list = append(list, sub)
	}
	return list, nil
}

// fetchFromSecurityTrails 从SecurityTrails获取子域名
func (s *SubdomainCollector) fetchFromSecurityTrails(domain string) ([]string, error) {
	return s.fetchFromSecurityTrailsContext(context.Background(), domain)
}

func (s *SubdomainCollector) fetchFromSecurityTrailsContext(ctx context.Context, domain string) ([]string, error) {
	apiKeys := s.getAPIKeys()
	apiKey, ok := apiKeys["securitytrails_key"]
	if !ok || apiKey == "" {
		return nil, nil // 静默跳过未配置的数据源
	}

	url := fmt.Sprintf("https://api.securitytrails.com/v1/domain/%s/subdomains", domain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("创建SecurityTrails请求失败: %v", err)
	}

	req.Header.Set("APIKEY", apiKey)

	pool := getHTTPClientPool()
	client := pool.GetClient("SecurityTrails", 30*time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("SecurityTrails请求失败: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return nil, nil // 认证失败，静默跳过（API Key无效或未授权）
	}
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("SecurityTrails返回状态码%d: %s", resp.StatusCode, string(body))
	}

	var result struct {
		Subdomains []string `json:"subdomains"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("解析SecurityTrails响应失败: %v", err)
	}

	var fullSubdomains []string
	for _, sub := range result.Subdomains {
		fullSubdomains = append(fullSubdomains, sub+"."+domain)
	}
	return fullSubdomains, nil
}

// fetchFromVirusTotal 从VirusTotal获取子域名
func (s *SubdomainCollector) fetchFromVirusTotal(domain string) ([]string, error) {
	return s.fetchFromVirusTotalContext(context.Background(), domain)
}

func (s *SubdomainCollector) fetchFromVirusTotalContext(ctx context.Context, domain string) ([]string, error) {
	apiKeys := s.getAPIKeys()
	apiKey, ok := apiKeys["virustotal_key"]
	if !ok || apiKey == "" {
		return nil, nil // 静默跳过未配置的数据源
	}

	url := fmt.Sprintf("https://www.virustotal.com/api/v3/domains/%s/subdomains", domain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("创建VirusTotal请求失败: %v", err)
	}

	req.Header.Set("x-apikey", apiKey)

	pool := getHTTPClientPool()
	client := pool.GetClient("VirusTotal", 30*time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("VirusTotal请求失败: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return nil, nil // 认证失败，静默跳过（API Key无效或未授权）
	}
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("VirusTotal返回状态码%d: %s", resp.StatusCode, string(body))
	}

	var result struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("解析VirusTotal响应失败: %v", err)
	}

	var subdomains []string
	for _, item := range result.Data {
		if item.ID != domain {
			subdomains = append(subdomains, item.ID)
		}
	}
	return subdomains, nil
}

// fetchFromZoomEye 从ZoomEye获取子域名
func (s *SubdomainCollector) fetchFromZoomEye(domain string) ([]string, error) {
	return s.fetchFromZoomEyeContext(context.Background(), domain)
}

func (s *SubdomainCollector) fetchFromZoomEyeContext(ctx context.Context, domain string) ([]string, error) {
	apiKeys := s.getAPIKeys()
	apiKey, ok := apiKeys["zoomeye_key"]
	if !ok || apiKey == "" {
		return nil, nil // 静默跳过未配置的数据源
	}

	url := fmt.Sprintf("https://api.zoomeye.org/domain/search?q=%s&type=1&page=1", domain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("创建ZoomEye请求失败: %v", err)
	}

	req.Header.Set("API-KEY", apiKey)

	pool := getHTTPClientPool()
	client := pool.GetClient("ZoomEye", 30*time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ZoomEye请求失败: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return nil, nil // 认证失败，静默跳过（API Key无效或未授权）
	}
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("ZoomEye返回状态码%d: %s", resp.StatusCode, string(body))
	}

	var result struct {
		List []struct {
			Name string `json:"name"`
		} `json:"list"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("解析ZoomEye响应失败: %v", err)
	}

	subdomains := make(map[string]bool)
	for _, item := range result.List {
		// 清理并验证域名
		cleanName := cleanDomainString(item.Name)
		if cleanName != "" && isValidSubdomain(cleanName, domain) {
			subdomains[cleanName] = true
		}
	}

	var list []string
	for sub := range subdomains {
		list = append(list, sub)
	}
	return list, nil
}

// fetchFromAlienVault 从AlienVault OTX获取子域名（增强版：URL_LIST + Passive DNS）
func (s *SubdomainCollector) fetchFromAlienVault(domain string) ([]string, error) {
	return s.fetchFromAlienVaultContext(context.Background(), domain)
}

func (s *SubdomainCollector) fetchFromAlienVaultContext(ctx context.Context, domain string) ([]string, error) {
	fmt.Printf("🔍 AlienVault OTX威胁情报: %s\n", domain)

	subdomains := make(map[string]bool)

	// AlienVault OTX 的 URL_LIST API 是公开的，不需要 API Key！
	// 这是一个非常强大的数据源，可以获取大量历史 URL

	// 1. 从 URL_LIST API 获取（公开，无需认证）
	urlListSubs, err := s.fetchFromAlienVaultURLListContext(ctx, domain)
	if err != nil {
		fmt.Printf("  ⚠️ AlienVault URL_LIST 失败: %v\n", err)
	} else {
		for _, sub := range urlListSubs {
			subdomains[sub] = true
		}
		fmt.Printf("  ✅ URL_LIST: %d 个子域名\n", len(urlListSubs))
	}

	// 2. 从 Passive DNS API 获取（需要 API Key，但可选）
	apiKeys := s.getAPIKeys()
	apiKey, ok := apiKeys["alienvault_key"]
	if ok && apiKey != "" {
		passiveDNSSubs, err := s.fetchFromAlienVaultPassiveDNSContext(ctx, domain, apiKey)
		if err != nil {
			fmt.Printf("  ⚠️ AlienVault Passive DNS 失败: %v\n", err)
		} else {
			for _, sub := range passiveDNSSubs {
				subdomains[sub] = true
			}
			fmt.Printf("  ✅ Passive DNS: %d 个子域名\n", len(passiveDNSSubs))
		}
	}

	var list []string
	for sub := range subdomains {
		list = append(list, sub)
	}

	fmt.Printf("✅ AlienVault: 总计发现 %d 个子域名\n", len(list))
	return list, nil
}

// fetchFromAlienVaultURLList 从 AlienVault URL_LIST API 获取子域名（公开，无需 API Key）
// 优化版：并发请求多页，大幅提升速度
func (s *SubdomainCollector) fetchFromAlienVaultURLList(domain string) ([]string, error) {
	return s.fetchFromAlienVaultURLListContext(context.Background(), domain)
}

func (s *SubdomainCollector) fetchFromAlienVaultURLListContext(ctx context.Context, domain string) ([]string, error) {
	// 使用预分配容量的map
	subdomains := make(map[string]bool, 1000) // AlienVault数据量大，预估1000

	// URL_LIST API 支持分页，每页最多 10000 条
	pageSize := 10000
	maxPages := 10 // 最多查询 10 页（10万条 URL）
	prefetch := 3  // 保留适度预取，但不一次性打满10页
	inFlight := 0
	nextPage := 1

	// 结果响应结构
	type pageResult struct {
		page     int
		urlCount int
		subs     map[string]bool
		hasNext  bool
		err      error
	}
	resultChan := make(chan pageResult, prefetch)
	pool := getHTTPClientPool()
	client := pool.GetClient("AlienVault", 60*time.Second)

	fetchPage := func(page int) {
		if page > 1 {
			if !sleepWithContext(ctx, time.Duration(100*(page%5))*time.Millisecond) {
				resultChan <- pageResult{page: page, err: ctx.Err()}
				return
			}
		}

		url := fmt.Sprintf("https://otx.alienvault.com/api/v1/indicators/domain/%s/url_list?limit=%d&page=%d",
			domain, pageSize, page)
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if reqErr != nil {
			resultChan <- pageResult{page: page, err: fmt.Errorf("创建请求失败: %v", reqErr)}
			return
		}
		resp, err := client.Do(req)
		if err != nil {
			resultChan <- pageResult{page: page, err: fmt.Errorf("请求失败: %v", err)}
			return
		}
		defer resp.Body.Close()

		if resp.StatusCode != 200 {
			resultChan <- pageResult{page: page, err: fmt.Errorf("返回状态码: %d", resp.StatusCode)}
			return
		}

		var result struct {
			URLList []struct {
				URL      string `json:"url"`
				Domain   string `json:"domain"`
				Hostname string `json:"hostname"`
			} `json:"url_list"`
			HasNext bool `json:"has_next"`
		}

		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			resultChan <- pageResult{page: page, err: fmt.Errorf("解析响应失败: %v", err)}
			return
		}

		// 提取子域名（清理并验证域名，过滤通配符和非法字符）
		pageSubs := make(map[string]bool)
		for _, item := range result.URLList {
			// 优先使用 hostname 字段
			cleanHostname := cleanDomainString(item.Hostname)
			if cleanHostname != "" && isValidSubdomain(cleanHostname, domain) {
				pageSubs[cleanHostname] = true
			}
			// 从 URL 中提取域名
			if item.URL != "" {
				extractedDomain := extractDomain(item.URL)
				cleanExtracted := cleanDomainString(extractedDomain)
				if cleanExtracted != "" && isValidSubdomain(cleanExtracted, domain) {
					pageSubs[cleanExtracted] = true
				}
			}
			// domain 字段也可能包含子域名
			cleanDomain := cleanDomainString(item.Domain)
			if cleanDomain != "" && isValidSubdomain(cleanDomain, domain) {
				pageSubs[cleanDomain] = true
			}
		}

		resultChan <- pageResult{
			page:     page,
			urlCount: len(result.URLList),
			subs:     pageSubs,
			hasNext:  result.HasNext,
			err:      nil,
		}
	}

	for inFlight < prefetch && nextPage <= maxPages {
		go fetchPage(nextPage)
		nextPage++
		inFlight++
	}

	// 收集结果
	totalURLs := 0
	lastHasNext := true
	pageCount := 0

	for inFlight > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case res := <-resultChan:
			inFlight--
			pageCount++

			if res.err != nil {
				if res.page == 1 {
					return nil, res.err // 第一页失败则返回错误
				}
				fmt.Printf("    ⚠️ URL_LIST 第%d页失败: %v\n", res.page, res.err)
				continue
			}

			// 合并子域名
			for sub := range res.subs {
				subdomains[sub] = true
			}

			totalURLs += res.urlCount
			lastHasNext = res.hasNext

			fmt.Printf("    📄 URL_LIST 第%d页: 返回%d条URL，页内%d个子域名\n",
				res.page, res.urlCount, len(res.subs))

			// 如果这一页没有数据或没有下一页，提前停止发送新页码
			if res.urlCount == 0 || !res.hasNext {
				lastHasNext = false
				break
			}
			if nextPage <= maxPages {
				go fetchPage(nextPage)
				nextPage++
				inFlight++
			}
		}
	}

	// 预分配精确容量
	list := make([]string, 0, len(subdomains))
	for sub := range subdomains {
		list = append(list, sub)
	}

	fmt.Printf("    ✅ URL_LIST 并发收集完成: %d页，%d条URL，%d个唯一子域名 (hasNext=%v)\n",
		pageCount, totalURLs, len(list), lastHasNext)

	return list, nil
}

// fetchFromAlienVaultPassiveDNS 从 AlienVault Passive DNS API 获取子域名（需要 API Key）
func (s *SubdomainCollector) fetchFromAlienVaultPassiveDNS(domain, apiKey string) ([]string, error) {
	return s.fetchFromAlienVaultPassiveDNSContext(context.Background(), domain, apiKey)
}

func (s *SubdomainCollector) fetchFromAlienVaultPassiveDNSContext(ctx context.Context, domain, apiKey string) ([]string, error) {
	url := fmt.Sprintf("https://otx.alienvault.com/api/v1/indicators/domain/%s/passive_dns", domain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("创建请求失败: %v", err)
	}

	req.Header.Set("X-OTX-API-KEY", apiKey)

	pool := getHTTPClientPool()
	client := pool.GetClient("AlienVault", 30*time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求失败: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return nil, nil // 认证失败，静默跳过（API Key无效或未授权）
	}
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("返回状态码%d: %s", resp.StatusCode, string(body))
	}

	var result struct {
		PassiveDNS []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("解析响应失败: %v", err)
	}

	subdomains := make(map[string]bool)
	for _, record := range result.PassiveDNS {
		// 清理并验证域名
		cleanHostname := cleanDomainString(record.Hostname)
		if cleanHostname != "" && isValidSubdomain(cleanHostname, domain) {
			subdomains[cleanHostname] = true
		}
	}

	var list []string
	for sub := range subdomains {
		list = append(list, sub)
	}
	return list, nil
}

// fetchFromRapidDNS 从RapidDNS获取子域名（带重试机制）
func (s *SubdomainCollector) fetchFromRapidDNS(domain string) ([]string, error) {
	return s.fetchFromRapidDNSContext(context.Background(), domain)
}

func (s *SubdomainCollector) fetchFromRapidDNSContext(ctx context.Context, domain string) ([]string, error) {
	fmt.Printf("🔍 RapidDNS: %s\n", domain)

	url := fmt.Sprintf("https://rapiddns.io/subdomain/%s?full=1", domain)
	config := getRetryConfig("RapidDNS")

	resp, err := httpGetWithRetryContext(ctx, url, "RapidDNS", config)
	if err != nil {
		return nil, fmt.Errorf("请求失败: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %v", err)
	}

	content := string(body)
	subdomains := make(map[string]bool)

	lines := strings.Split(content, "\n")
	for _, line := range lines {
		if strings.Contains(line, "<td>") && strings.Contains(line, domain) {
			start := strings.Index(line, "<td>")
			end := strings.Index(line, "</td>")
			if start != -1 && end != -1 {
				subdomain := strings.TrimSpace(line[start+4 : end])
				// 清理并验证域名
				cleanSubdomain := cleanDomainString(subdomain)
				if cleanSubdomain != "" && isValidSubdomain(cleanSubdomain, domain) {
					subdomains[cleanSubdomain] = true
				}
			}
		}
	}

	var list []string
	for sub := range subdomains {
		list = append(list, sub)
	}

	fmt.Printf("✅ RapidDNS: 发现 %d 个子域名\n", len(list))
	return list, nil
}

// fetchFromHackerTarget 从HackerTarget获取子域名（带重试机制）
func (s *SubdomainCollector) fetchFromHackerTarget(domain string) ([]string, error) {
	return s.fetchFromHackerTargetContext(context.Background(), domain)
}

func (s *SubdomainCollector) fetchFromHackerTargetContext(ctx context.Context, domain string) ([]string, error) {
	fmt.Printf("🔍 HackerTarget: %s\n", domain)

	url := fmt.Sprintf("https://api.hackertarget.com/hostsearch/?q=%s", domain)
	config := getRetryConfig("HackerTarget")

	resp, err := httpGetWithRetryContext(ctx, url, "HackerTarget", config)
	if err != nil {
		return nil, fmt.Errorf("请求失败: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %v", err)
	}

	content := string(body)
	if strings.Contains(content, "error") {
		return nil, fmt.Errorf("API返回错误: %s", content)
	}

	subdomains := make(map[string]bool)
	lines := strings.Split(content, "\n")
	for _, line := range lines {
		parts := strings.Split(line, ",")
		if len(parts) > 0 {
			subdomain := strings.TrimSpace(parts[0])
			// 清理并验证域名
			cleanSubdomain := cleanDomainString(subdomain)
			if cleanSubdomain != "" && isValidSubdomain(cleanSubdomain, domain) {
				subdomains[cleanSubdomain] = true
			}
		}
	}

	var list []string
	for sub := range subdomains {
		list = append(list, sub)
	}

	fmt.Printf("✅ HackerTarget: 发现 %d 个子域名\n", len(list))
	return list, nil
}

// fetchFromThreatMiner 从ThreatMiner获取子域名（免费）
func (s *SubdomainCollector) fetchFromThreatMiner(domain string) ([]string, error) {
	return s.fetchFromThreatMinerContext(context.Background(), domain)
}

func (s *SubdomainCollector) fetchFromThreatMinerContext(ctx context.Context, domain string) ([]string, error) {
	url := fmt.Sprintf("https://api.threatminer.org/v2/domain.php?q=%s&rt=5", domain)

	pool := getHTTPClientPool()
	client := pool.GetClient("ThreatMiner", 30*time.Second)
	req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if reqErr != nil {
		return nil, fmt.Errorf("创建ThreatMiner请求失败: %v", reqErr)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ThreatMiner请求失败: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("ThreatMiner返回状态码: %d", resp.StatusCode)
	}

	var result struct {
		StatusCode string   `json:"status_code"`
		Results    []string `json:"results"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("解析ThreatMiner响应失败: %v", err)
	}

	if result.StatusCode != "200" {
		return nil, fmt.Errorf("ThreatMiner API返回错误状态: %s", result.StatusCode)
	}

	subdomains := make(map[string]bool)
	for _, sub := range result.Results {
		// 清理并验证域名
		cleanSub := cleanDomainString(sub)
		if cleanSub != "" && isValidSubdomain(cleanSub, domain) {
			subdomains[cleanSub] = true
		}
	}

	var list []string
	for sub := range subdomains {
		list = append(list, sub)
	}
	return list, nil
}
