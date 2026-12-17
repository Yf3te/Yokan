package subdomain

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/search_engines"
	"yokantest2/internal/utils"
)

// EnhancedScanner 增强版子域名扫描器
// 整合多个数据源：FOFA、Hunter、被动DNS、证书透明度等
type EnhancedScanner struct {
	config       EnhancedScanConfig
	progressChan chan ProgressUpdate
	resultChan   chan SubdomainResult
	deduplicator *SubdomainDeduplicator
	rateLimiter  *RateLimiter
}

// EnhancedScanConfig 增强扫描配置
type EnhancedScanConfig struct {
	// 搜索引擎配置
	UseFOFA     bool   `json:"use_fofa"`
	FOFAKey     string `json:"fofa_key"`
	FOFAEmail   string `json:"fofa_email"`
	FOFAMaxSize int    `json:"fofa_max_size"` // FOFA最大查询数量

	UseHunter     bool   `json:"use_hunter"`
	HunterKey     string `json:"hunter_key"`
	HunterMaxSize int    `json:"hunter_max_size"` // Hunter最大查询数量

	// 其他数据源
	UseCertSearch   bool `json:"use_cert_search"`   // 证书透明度查询
	UsePassiveDNS   bool `json:"use_passive_dns"`   // 被动DNS查询
	UseBrute        bool `json:"use_brute"`         // 暴力枚举
	UseJSCrawl      bool `json:"use_js_crawl"`      // JS/Header爬取
	UseZoneTransfer bool `json:"use_zone_transfer"` // DNS区域传送
	UsePermutation  bool `json:"use_permutation"`   // 排列变异

	// 性能配置
	Concurrency int      `json:"concurrency"` // 并发数
	Timeout     int      `json:"timeout"`     // 超时时间(秒)
	DNSResolve  bool     `json:"dns_resolve"` // 是否进行DNS解析验证
	DNSServers  []string `json:"dns_servers"` // DNS服务器列表

	// 去重和过滤
	DeduplicateIP  bool `json:"deduplicate_ip"`  // 是否对IP去重
	FilterWildcard bool `json:"filter_wildcard"` // 是否过滤泛解析
}

// ProgressUpdate 进度更新
type ProgressUpdate struct {
	Source    string    `json:"source"`    // 数据源名称
	Current   int       `json:"current"`   // 当前进度
	Total     int       `json:"total"`     // 总数
	Status    string    `json:"status"`    // 状态：running/completed/failed
	Message   string    `json:"message"`   // 消息
	Timestamp time.Time `json:"timestamp"` // 时间戳
}

// SubdomainDeduplicator 子域名去重器
type SubdomainDeduplicator struct {
	mu          sync.RWMutex
	domainSet   map[string]bool
	ipSet       map[string]bool
	domainToIPs map[string][]string
}

// RateLimiter 速率限制器
type RateLimiter struct {
	tokens chan struct{}
	rate   time.Duration
}

// NewEnhancedScanner 创建增强版扫描器
func NewEnhancedScanner(config EnhancedScanConfig) *EnhancedScanner {
	// 设置默认值
	if config.Concurrency <= 0 {
		config.Concurrency = 10
	}
	if config.Timeout <= 0 {
		config.Timeout = 30
	}
	if config.FOFAMaxSize <= 0 {
		config.FOFAMaxSize = 10000
	}
	if config.HunterMaxSize <= 0 {
		config.HunterMaxSize = 10000
	}
	if len(config.DNSServers) == 0 {
		config.DNSServers = []string{"8.8.8.8:53", "1.1.1.1:53"}
	}

	return &EnhancedScanner{
		config:       config,
		progressChan: make(chan ProgressUpdate, 100),
		resultChan:   make(chan SubdomainResult, 1000),
		deduplicator: NewSubdomainDeduplicator(),
		rateLimiter:  NewRateLimiter(config.Concurrency, time.Second),
	}
}

// NewSubdomainDeduplicator 创建去重器
func NewSubdomainDeduplicator() *SubdomainDeduplicator {
	return &SubdomainDeduplicator{
		domainSet:   make(map[string]bool),
		ipSet:       make(map[string]bool),
		domainToIPs: make(map[string][]string),
	}
}

// NewRateLimiter 创建速率限制器
func NewRateLimiter(capacity int, rate time.Duration) *RateLimiter {
	rl := &RateLimiter{
		tokens: make(chan struct{}, capacity),
		rate:   rate,
	}

	// 初始化令牌桶
	for i := 0; i < capacity; i++ {
		rl.tokens <- struct{}{}
	}

	// 定期补充令牌
	go func() {
		ticker := time.NewTicker(rate)
		defer ticker.Stop()
		for range ticker.C {
			select {
			case rl.tokens <- struct{}{}:
			default:
			}
		}
	}()

	return rl
}

// Wait 等待获取令牌
func (rl *RateLimiter) Wait(ctx context.Context) error {
	select {
	case <-rl.tokens:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Add 添加子域名（去重）
func (d *SubdomainDeduplicator) Add(domain string, ips []string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" || d.domainSet[domain] {
		return false
	}

	d.domainSet[domain] = true
	d.domainToIPs[domain] = ips

	for _, ip := range ips {
		d.ipSet[ip] = true
	}

	return true
}

// Contains 检查是否已存在
func (d *SubdomainDeduplicator) Contains(domain string) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.domainSet[strings.ToLower(strings.TrimSpace(domain))]
}

// Count 获取去重后的数量
func (d *SubdomainDeduplicator) Count() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.domainSet)
}

// GetAllDomains 获取所有已发现的域名（供Phase 2使用）
func (d *SubdomainDeduplicator) GetAllDomains() []string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	domains := make([]string, 0, len(d.domainSet))
	for domain := range d.domainSet {
		domains = append(domains, domain)
	}
	return domains
}

// Scan 执行增强扫描（两阶段架构）
func (s *EnhancedScanner) Scan(ctx context.Context, domain string) ([]SubdomainResult, error) {
	fmt.Printf("🚀 开始增强子域名扫描: %s\n", domain)
	fmt.Printf("📊 配置: FOFA=%v, Hunter=%v, Brute=%v, CT=%v, ZoneTransfer=%v, JSCrawl=%v, Permutation=%v\n",
		s.config.UseFOFA, s.config.UseHunter, s.config.UseBrute,
		s.config.UseCertSearch, s.config.UseZoneTransfer,
		s.config.UseJSCrawl, s.config.UsePermutation)

	results := make([]SubdomainResult, 0)
	resultsMu := sync.Mutex{}

	// 启动结果收集协程
	done := make(chan struct{})
	go func() {
		for result := range s.resultChan {
			resultsMu.Lock()
			results = append(results, result)
			resultsMu.Unlock()
		}
		close(done)
	}()

	// === Phase 1: 并行被动/主动收集 ===
	var wg1 sync.WaitGroup

	if s.config.UseFOFA && s.config.FOFAKey != "" {
		wg1.Add(1)
		go func() { defer wg1.Done(); s.scanWithFOFA(ctx, domain) }()
	}
	if s.config.UseHunter && s.config.HunterKey != "" {
		wg1.Add(1)
		go func() { defer wg1.Done(); s.scanWithHunter(ctx, domain) }()
	}
	if s.config.UseCertSearch {
		wg1.Add(1)
		go func() { defer wg1.Done(); s.scanWithCertSearch(ctx, domain) }()
	}
	if s.config.UsePassiveDNS {
		wg1.Add(1)
		go func() { defer wg1.Done(); s.scanWithPassiveDNS(ctx, domain) }()
	}
	if s.config.UseBrute {
		wg1.Add(1)
		go func() { defer wg1.Done(); s.scanWithBrute(ctx, domain) }()
	}
	if s.config.UseZoneTransfer {
		wg1.Add(1)
		go func() { defer wg1.Done(); s.scanWithZoneTransfer(ctx, domain) }()
	}

	wg1.Wait()
	fmt.Printf("📊 Phase 1 完成，已发现 %d 个子域名\n", s.deduplicator.Count())

	// === Phase 2: 依赖Phase 1结果的模块 ===
	var wg2 sync.WaitGroup

	if s.config.UseJSCrawl && s.deduplicator.Count() > 0 {
		wg2.Add(1)
		go func() { defer wg2.Done(); s.scanWithJSCrawl(ctx, domain) }()
	}
	if s.config.UsePermutation && s.deduplicator.Count() > 0 {
		wg2.Add(1)
		go func() { defer wg2.Done(); s.scanWithPermutation(ctx, domain) }()
	}

	wg2.Wait()
	close(s.resultChan)
	<-done // 等待结果收集完成

	fmt.Printf("✅ 扫描完成，共发现 %d 个子域名\n", len(results))
	return results, nil
}

// scanWithFOFA 使用FOFA搜索
func (s *EnhancedScanner) scanWithFOFA(ctx context.Context, domain string) {
	s.sendProgress("FOFA", 0, 0, "running", "开始FOFA查询...")

	// 构建FOFA查询语句
	query := fmt.Sprintf("domain=\"%s\"", domain)

	params := search_engines.FofaParams{
		Query:    query,
		APIKey:   s.config.FOFAKey,
		APIEmail: s.config.FOFAEmail,
		Size:     s.config.FOFAMaxSize,
		Fields:   "host,ip,port,domain,protocol,title",
	}

	fofaResults, total, err := search_engines.FofaSearch(params)
	if err != nil {
		s.sendProgress("FOFA", 0, 0, "failed", fmt.Sprintf("FOFA查询失败: %v", err))
		return
	}

	fmt.Printf("📡 FOFA返回 %d 条结果\n", total)
	s.sendProgress("FOFA", 0, total, "running", fmt.Sprintf("处理%d条结果...", total))

	// 处理结果
	processed := 0
	for _, result := range fofaResults {
		if ctx.Err() != nil {
			break
		}

		subdomain := extractSubdomain(result.Host, result.Domain, domain)
		if subdomain == "" {
			continue
		}

		// DNS解析（如果启用）
		var ips []string
		if s.config.DNSResolve {
			ips = s.resolveDNS(subdomain)
		} else if result.IP != "" {
			ips = []string{result.IP}
		}

		// 去重并添加
		if s.deduplicator.Add(subdomain, ips) {
			s.resultChan <- SubdomainResult{
				Domain:    subdomain,
				IP:        ips,
				Source:    "FOFA",
				IsActive:  len(ips) > 0,
				Timestamp: time.Now(),
			}
		}

		processed++
		if processed%100 == 0 {
			s.sendProgress("FOFA", processed, total, "running",
				fmt.Sprintf("已处理%d/%d", processed, total))
		}
	}

	s.sendProgress("FOFA", processed, total, "completed",
		fmt.Sprintf("完成，发现%d个唯一子域名", s.deduplicator.Count()))
}

// scanWithHunter 使用Hunter搜索
func (s *EnhancedScanner) scanWithHunter(ctx context.Context, domain string) {
	s.sendProgress("Hunter", 0, 0, "running", "开始Hunter查询...")

	// 构建Hunter查询语句
	query := fmt.Sprintf("domain=\"%s\"", domain)

	params := search_engines.HunterParams{
		Query:    query,
		APIKey:   s.config.HunterKey,
		Page:     1,
		PageSize: min(s.config.HunterMaxSize, 100), // Hunter单页最大100
	}

	hunterResults, totalCount, err := search_engines.HunterSearch(params)
	if err != nil {
		s.sendProgress("Hunter", 0, 0, "failed", fmt.Sprintf("Hunter查询失败: %v", err))
		return
	}

	total := len(hunterResults)
	_ = totalCount // 总数可用于后续分页
	fmt.Printf("📡 Hunter返回 %d 条结果\n", total)
	s.sendProgress("Hunter", 0, total, "running", fmt.Sprintf("处理%d条结果...", total))

	// 处理结果
	processed := 0
	for _, result := range hunterResults {
		if ctx.Err() != nil {
			break
		}

		subdomain := extractSubdomain(result.URL, result.Domain, domain)
		if subdomain == "" {
			continue
		}

		// DNS解析（如果启用）
		var ips []string
		if s.config.DNSResolve {
			ips = s.resolveDNS(subdomain)
		} else if result.IP != "" {
			ips = []string{result.IP}
		}

		// 去重并添加
		if s.deduplicator.Add(subdomain, ips) {
			s.resultChan <- SubdomainResult{
				Domain:    subdomain,
				IP:        ips,
				Source:    "Hunter",
				IsActive:  len(ips) > 0,
				Timestamp: time.Now(),
			}
		}

		processed++
	}

	s.sendProgress("Hunter", processed, total, "completed",
		fmt.Sprintf("完成，发现%d个唯一子域名", s.deduplicator.Count()))
}

// scanWithCertSearch 证书透明度查询（使用CTLogScanner）
func (s *EnhancedScanner) scanWithCertSearch(ctx context.Context, domain string) {
	s.sendProgress("CertSearch", 0, 0, "running", "开始证书透明度查询...")

	ct := NewCTLogScanner(time.Duration(s.config.Timeout)*time.Second, s.progressChan)
	results := ct.Scan(ctx, domain)

	added := 0
	for _, r := range results {
		if s.deduplicator.Add(r.Domain, r.IP) {
			s.resultChan <- r
			added++
		}
	}

	s.sendProgress("CertSearch", added, len(results), "completed",
		fmt.Sprintf("证书透明度查询完成，发现%d个子域名", added))
}

// scanWithPassiveDNS 被动DNS查询
func (s *EnhancedScanner) scanWithPassiveDNS(ctx context.Context, domain string) {
	s.sendProgress("PassiveDNS", 0, 0, "running", "开始被动DNS查询...")

	// TODO: 实现被动DNS查询
	// 可以对接 SecurityTrails, VirusTotal 等API

	s.sendProgress("PassiveDNS", 0, 0, "completed", "被动DNS查询完成")
}

// scanWithBrute 暴力枚举（使用BruteForcer + 泛解析对抗）
func (s *EnhancedScanner) scanWithBrute(ctx context.Context, domain string) {
	s.sendProgress("Brute", 0, 0, "running", "开始暴力枚举...")

	bf := NewBruteForcer(s.config.DNSServers, s.config.Concurrency, 3*time.Second, s.progressChan)

	// 泛解析检测
	if s.config.FilterWildcard {
		isWild, wildIPs := bf.DetectWildcard(ctx, domain)
		if isWild {
			s.sendProgress("Brute", 0, 0, "running",
				fmt.Sprintf("检测到泛解析，过滤IP: %v", wildIPs))
		}
	}

	// 加载字典
	prefixes := GetDefaultPrefixes()

	// 执行暴力枚举
	results := bf.BruteForce(ctx, domain, prefixes)
	added := 0
	for _, r := range results {
		if s.deduplicator.Add(r.Domain, r.IP) {
			s.resultChan <- r
			added++
		}
	}

	s.sendProgress("Brute", len(prefixes), len(prefixes), "completed",
		fmt.Sprintf("暴力枚举完成，发现%d个子域名", added))
}

// scanWithZoneTransfer DNS区域传送探测
func (s *EnhancedScanner) scanWithZoneTransfer(ctx context.Context, domain string) {
	s.sendProgress("ZoneTransfer", 0, 0, "running", "开始DNS区域传送检测...")

	zt := NewZoneTransferScanner(time.Duration(s.config.Timeout)*time.Second, s.progressChan)
	results := zt.Scan(ctx, domain)

	added := 0
	for _, r := range results {
		if s.deduplicator.Add(r.Domain, r.IP) {
			s.resultChan <- r
			added++
		}
	}

	s.sendProgress("ZoneTransfer", added, len(results), "completed",
		fmt.Sprintf("区域传送检测完成，发现%d个子域名", added))
}

// scanWithJSCrawl JS/Header爬取（Phase 2，依赖Phase 1结果）
func (s *EnhancedScanner) scanWithJSCrawl(ctx context.Context, domain string) {
	s.sendProgress("JSCrawl", 0, 0, "running", "开始JS/Header爬取...")

	existingDomains := s.deduplicator.GetAllDomains()
	var urls []string
	for _, d := range existingDomains {
		urls = append(urls, "https://"+d)
	}

	ws := NewWebScraper(domain, s.config.Concurrency, 15*time.Second, s.progressChan)
	results := ws.ScrapeAll(ctx, urls)

	added := 0
	for _, r := range results {
		if s.deduplicator.Add(r.Domain, r.IP) {
			s.resultChan <- r
			added++
		}
	}

	s.sendProgress("JSCrawl", added, len(results), "completed",
		fmt.Sprintf("JS/Header爬取完成，发现%d个新子域名", added))
}

// scanWithPermutation 排列变异（Phase 2，依赖Phase 1结果）
func (s *EnhancedScanner) scanWithPermutation(ctx context.Context, domain string) {
	s.sendProgress("Permutation", 0, 0, "running", "开始排列变异...")

	existingDomains := s.deduplicator.GetAllDomains()
	bf := NewBruteForcer(s.config.DNSServers, s.config.Concurrency, 3*time.Second, s.progressChan)

	// 继承泛解析检测结果
	if s.config.FilterWildcard {
		bf.DetectWildcard(ctx, domain)
	}

	results := bf.Permutate(ctx, domain, existingDomains)
	added := 0
	for _, r := range results {
		if s.deduplicator.Add(r.Domain, r.IP) {
			s.resultChan <- r
			added++
		}
	}

	s.sendProgress("Permutation", added, len(results), "completed",
		fmt.Sprintf("排列变异完成，发现%d个新子域名", added))
}

// GetDefaultPrefixes 获取默认字典前缀
func GetDefaultPrefixes() []string {
	return []string{
		"www", "mail", "ftp", "smtp", "pop", "imap", "ns1", "ns2", "ns3",
		"dns", "mx", "vpn", "remote", "admin", "portal", "api", "dev",
		"test", "staging", "prod", "app", "web", "m", "mobile", "wap",
		"cdn", "static", "img", "images", "media", "video", "download",
		"docs", "doc", "help", "support", "wiki", "blog", "forum",
		"shop", "store", "pay", "payment", "gateway", "auth", "login",
		"sso", "oauth", "id", "account", "user", "member", "crm",
		"erp", "oa", "hr", "git", "gitlab", "github", "svn", "jenkins",
		"ci", "cd", "build", "deploy", "monitor", "grafana", "prometheus",
		"kibana", "elastic", "log", "logs", "syslog", "zabbix", "nagios",
		"db", "database", "mysql", "postgres", "redis", "mongo", "mq",
		"rabbitmq", "kafka", "es", "search", "solr", "proxy", "nginx",
		"apache", "tomcat", "node", "go", "java", "php", "python",
		"internal", "intranet", "private", "corp", "office", "work",
		"backup", "bak", "old", "new", "v1", "v2", "v3", "beta", "alpha",
		"demo", "sandbox", "uat", "pre", "gray", "canary", "edge",
		"ws", "wss", "socket", "realtime", "push", "notify", "msg",
		"chat", "im", "email", "webmail", "exchange", "outlook",
		"oss", "s3", "storage", "file", "upload", "assets", "resource",
		"status", "health", "ping", "trace", "debug", "info",
	}
}

// resolveDNS DNS解析
func (s *EnhancedScanner) resolveDNS(domain string) []string {
	var ips []string
	if err := utils.EnsureRawDirectDialAllowed(nil, utils.ProxyClassSubdomain, "增强子域名DNS解析"); err != nil {
		fmt.Printf("⚠️ [Subdomain] %v\n", err)
		return ips
	}

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{
				Timeout: time.Duration(s.config.Timeout) * time.Second,
			}
			// 使用配置的DNS服务器
			if len(s.config.DNSServers) > 0 {
				return d.DialContext(ctx, network, s.config.DNSServers[0])
			}
			return d.DialContext(ctx, network, address)
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(),
		time.Duration(s.config.Timeout)*time.Second)
	defer cancel()

	addrs, err := resolver.LookupHost(ctx, domain)
	if err == nil {
		ips = addrs
	}

	return ips
}

// sendProgress 发送进度更新
func (s *EnhancedScanner) sendProgress(source string, current, total int, status, message string) {
	select {
	case s.progressChan <- ProgressUpdate{
		Source:    source,
		Current:   current,
		Total:     total,
		Status:    status,
		Message:   message,
		Timestamp: time.Now(),
	}:
	default:
	}
}

// GetProgressChan 获取进度通道
func (s *EnhancedScanner) GetProgressChan() <-chan ProgressUpdate {
	return s.progressChan
}
