package subdomain

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"yokantest2/internal/utils"
)

// BruteForcer DNS暴力枚举器（带泛解析对抗和排列变异）
type BruteForcer struct {
	dnsServers   []string        // DNS服务器列表
	concurrency  int             // 并发数
	timeout      time.Duration   // 单次DNS查询超时
	wildcardIPs  map[string]bool // 泛解析IP集合
	isWildcard   bool            // 是否存在泛解析
	serverIndex  uint32          // round-robin计数器
	progressChan chan ProgressUpdate
	initErr      error
}

// NewBruteForcer 创建DNS暴力枚举器
func NewBruteForcer(dnsServers []string, concurrency int, timeout time.Duration, progressChan chan ProgressUpdate) *BruteForcer {
	if len(dnsServers) == 0 {
		dnsServers = []string{"8.8.8.8:53", "1.1.1.1:53", "114.114.114.114:53"}
	}
	if concurrency <= 0 {
		concurrency = 200
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	return &BruteForcer{
		dnsServers:   dnsServers,
		concurrency:  concurrency,
		timeout:      timeout,
		wildcardIPs:  make(map[string]bool),
		progressChan: progressChan,
		initErr:      utils.EnsureRawDirectDialAllowed(nil, utils.ProxyClassSubdomain, "子域名DNS爆破"),
	}
}

// nextDNSServer round-robin选择DNS服务器
func (b *BruteForcer) nextDNSServer() string {
	idx := atomic.AddUint32(&b.serverIndex, 1)
	return b.dnsServers[int(idx)%len(b.dnsServers)]
}

// DetectWildcard 泛解析检测
// 解析3个随机子域名，若全部解析到相同IP则标记为泛解析
func (b *BruteForcer) DetectWildcard(ctx context.Context, domain string) (bool, []string) {
	if b.initErr != nil {
		fmt.Printf("⚠️ [Subdomain] %v\n", b.initErr)
		return false, nil
	}
	fmt.Printf("🔍 开始泛解析检测: %s\n", domain)

	var allIPs []map[string]bool
	for i := 0; i < 3; i++ {
		randBytes := make([]byte, 8)
		rand.Read(randBytes)
		randName := hex.EncodeToString(randBytes) + "." + domain

		ips, err := b.dnsLookupA(ctx, randName)
		if err != nil || len(ips) == 0 {
			fmt.Printf("  ✅ 随机域名 %s 无解析，非泛解析\n", randName)
			return false, nil
		}

		ipSet := make(map[string]bool)
		for _, ip := range ips {
			ipSet[ip] = true
		}
		allIPs = append(allIPs, ipSet)
	}

	// 检查3次解析结果是否有交集
	commonIPs := make(map[string]bool)
	for ip := range allIPs[0] {
		inAll := true
		for _, ipSet := range allIPs[1:] {
			if !ipSet[ip] {
				inAll = false
				break
			}
		}
		if inAll {
			commonIPs[ip] = true
		}
	}

	if len(commonIPs) > 0 {
		b.isWildcard = true
		b.wildcardIPs = commonIPs
		var ipList []string
		for ip := range commonIPs {
			ipList = append(ipList, ip)
		}
		fmt.Printf("  ⚠️ 检测到泛解析! 泛解析IP: %v\n", ipList)
		return true, ipList
	}

	fmt.Printf("  ✅ 未检测到泛解析\n")
	return false, nil
}

// dnsLookupA 使用miekg/dns进行A记录查询，失败自动换服务器重试
func (b *BruteForcer) dnsLookupA(ctx context.Context, fqdn string) ([]string, error) {
	if b.initErr != nil {
		return nil, b.initErr
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(fqdn), dns.TypeA)
	m.RecursionDesired = true

	c := new(dns.Client)
	c.Timeout = b.timeout

	// 第一次尝试
	server := b.nextDNSServer()
	r, _, err := c.ExchangeContext(ctx, m, server)
	if err != nil {
		// 换服务器重试一次
		server = b.nextDNSServer()
		r, _, err = c.ExchangeContext(ctx, m, server)
		if err != nil {
			return nil, err
		}
	}

	if r == nil || r.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("DNS查询失败: rcode=%d", r.Rcode)
	}

	var ips []string
	for _, ans := range r.Answer {
		if a, ok := ans.(*dns.A); ok {
			ips = append(ips, a.A.String())
		}
	}
	return ips, nil
}

// isWildcardIP 检查IP是否为泛解析IP
func (b *BruteForcer) isWildcardIP(ips []string) bool {
	if !b.isWildcard || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !b.wildcardIPs[ip] {
			return false // 有非泛解析IP，不是泛解析
		}
	}
	return true // 所有IP都是泛解析IP
}

// BruteForce 高并发字典爆破
func (b *BruteForcer) BruteForce(ctx context.Context, domain string, prefixes []string) []SubdomainResult {
	return b.runCandidates(ctx, domain, prefixes, "DNS爆破", "前缀", "DNSBrute")
}

func (b *BruteForcer) runCandidates(ctx context.Context, domain string, prefixes []string, stageLabel string, unitLabel string, resultSource string) []SubdomainResult {
	if b.initErr != nil {
		fmt.Printf("⚠️ [Subdomain] %v\n", b.initErr)
		return nil
	}
	total := len(prefixes)
	fmt.Printf("🔨 开始%s: %d个%s, 并发=%d\n", stageLabel, total, unitLabel, b.concurrency)
	if total == 0 {
		return nil
	}
	startTime := time.Now()

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		results []SubdomainResult
		jobs    = make(chan string)
		tested  int64
		found   int64
	)

	workerCount := b.concurrency
	if workerCount <= 0 {
		workerCount = 1
	}
	if workerCount > total {
		workerCount = total
	}

	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				if ctx.Err() != nil {
					continue
				}
				subdomain := p + "." + domain
				ips, err := b.dnsLookupA(ctx, subdomain)

				current := atomic.AddInt64(&tested, 1)

				if err == nil && len(ips) > 0 && !b.isWildcardIP(ips) {
					mu.Lock()
					results = append(results, SubdomainResult{
						Domain:    subdomain,
						IP:        ips,
						Source:    resultSource,
						IsActive:  true,
						Timestamp: time.Now(),
					})
					mu.Unlock()
					foundCount := atomic.AddInt64(&found, 1)
					fmt.Printf("  ✅ [%s #%d] %s → %v\n", stageLabel, foundCount, subdomain, ips)
				}

				if current%500 == 0 || int(current) == total {
					elapsed := time.Since(startTime).Seconds()
					if elapsed <= 0 {
						elapsed = 0.001
					}
					speed := float64(current) / elapsed
					fmt.Printf("  📊 %s进度: %d/%d (%.1f%%) | 发现: %d | %.0f/s\n",
						stageLabel,
						current, total, float64(current)/float64(total)*100,
						atomic.LoadInt64(&found), speed)
				}
			}
		}()
	}

feedLoop:
	for _, prefix := range prefixes {
		select {
		case <-ctx.Done():
			break feedLoop
		case jobs <- prefix:
		}
	}
	close(jobs)

	wg.Wait()
	elapsed := time.Since(startTime).Seconds()
	fmt.Printf("✅ %s完成: %d/%d, 发现 %d 个, 耗时 %.1fs\n",
		stageLabel, total, total, len(results), elapsed)
	return results
}

// 排列变异用的前缀/后缀/替换词
var (
	mutationPrefixes  = []string{"dev-", "test-", "staging-", "prod-", "api-", "v1-", "v2-", "pre-", "uat-", "beta-"}
	mutationSuffixes  = []string{"-dev", "-test", "-staging", "-prod", "-api", "-internal", "-admin", "-new", "-old", "-bak"}
	mutationSwapWords = []string{"dev", "test", "staging", "prod", "uat", "pre", "beta", "demo", "sandbox", "internal"}
)

// Permutate 基于已发现子域名生成变异候选并验证
func (b *BruteForcer) Permutate(ctx context.Context, domain string, existingSubdomains []string) []SubdomainResult {
	fmt.Printf("🔄 开始排列变异: 基于 %d 个已知子域名\n", len(existingSubdomains))

	candidates := make(map[string]bool)
	domainSuffix := "." + strings.ToLower(domain)

	for _, sub := range existingSubdomains {
		sub = strings.ToLower(sub)
		if !strings.HasSuffix(sub, domainSuffix) {
			continue
		}
		prefix := strings.TrimSuffix(sub, domainSuffix)
		if prefix == "" {
			continue
		}

		// 1. 前缀变异: dev-api, test-api
		for _, mp := range mutationPrefixes {
			candidates[mp+prefix] = true
		}
		// 2. 后缀变异: api-dev, api-test
		for _, ms := range mutationSuffixes {
			candidates[prefix+ms] = true
		}
		// 3. 数字变异: api→api1,api2,api01
		candidates[prefix+"1"] = true
		candidates[prefix+"2"] = true
		candidates[prefix+"01"] = true
		candidates[prefix+"02"] = true

		// 4. 多级子域名词替换: api.dev → api.test, api.staging
		parts := strings.Split(prefix, ".")
		if len(parts) >= 2 {
			for i, part := range parts {
				for _, swap := range mutationSwapWords {
					if part != swap {
						newParts := make([]string, len(parts))
						copy(newParts, parts)
						newParts[i] = swap
						candidates[strings.Join(newParts, ".")] = true
					}
				}
			}
		}
	}

	// 去除已存在的子域名
	existingSet := make(map[string]bool)
	for _, sub := range existingSubdomains {
		existingSet[strings.ToLower(sub)] = true
	}

	var uniqueCandidates []string
	for c := range candidates {
		full := c + domainSuffix[1:] // 去掉前导点
		if !existingSet[full] {
			uniqueCandidates = append(uniqueCandidates, c)
		}
	}

	fmt.Printf("  📊 生成 %d 个变异候选（去重后）\n", len(uniqueCandidates))

	// 用独立标签验证候选，避免日志和DNS字典爆破混淆
	return b.runCandidates(ctx, domain, uniqueCandidates, "排列变异验证", "候选", "Permutation")
}
