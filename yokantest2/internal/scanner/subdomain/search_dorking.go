package subdomain

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"yokantest2/internal/utils"
)

// SearchDorker 通过搜索引擎 site: 语法发现子域名
// 支持 Bing、百度，不依赖 API key，直接解析 HTML
type SearchDorker struct {
	client       *http.Client
	targetDomain string
	domainRegex  *regexp.Regexp
	progressChan chan ProgressUpdate
	initErr      error
}

// NewSearchDorker 创建搜索引擎 dorking 器
func NewSearchDorker(targetDomain string, timeout time.Duration, progressChan chan ProgressUpdate) *SearchDorker {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	escaped := regexp.QuoteMeta(targetDomain)
	domainRegex, _ := regexp.Compile(`(?i)([a-zA-Z0-9][-a-zA-Z0-9]*\.)+` + escaped)

	baseTransport := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:      10,
		DisableKeepAlives: true,
	}
	transport, err := utils.CreateManagedHTTPTransport(baseTransport, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassSubdomain,
	})
	client := &http.Client{
		Timeout:   timeout,
		Transport: baseTransport,
	}
	if err == nil {
		client.Transport = transport
	}
	return &SearchDorker{
		client:       client,
		targetDomain: strings.ToLower(targetDomain),
		domainRegex:  domainRegex,
		progressChan: progressChan,
		initErr:      err,
	}
}

// Dork 对所有搜索引擎执行 dorking，返回发现的子域名
func (s *SearchDorker) Dork(ctx context.Context) []SubdomainResult {
	if s.initErr != nil {
		fmt.Printf("⚠️ SearchDorker代理初始化失败: %v\n", s.initErr)
		return nil
	}
	fmt.Printf("🔍 [SearchDorker] 开始搜索引擎 dorking: %s\n", s.targetDomain)

	seen := make(map[string]bool)
	var results []SubdomainResult

	add := func(domains []string, source string) {
		for _, d := range domains {
			d = strings.ToLower(strings.TrimSpace(d))
			if d != "" && !seen[d] {
				seen[d] = true
				results = append(results, SubdomainResult{
					Domain: d, Source: source, IsActive: false, Timestamp: time.Now(),
				})
			}
		}
	}

	// Bing — 最稳定，支持 site: 语法，HTML 结构简单
	bingDomains := s.dorkBing(ctx)
	add(bingDomains, "BingDork")
	fmt.Printf("  ✅ Bing: %d 个子域名\n", len(bingDomains))

	if ctx.Err() != nil {
		return results
	}

	// 百度 — 对中国目标收录更全
	baiduDomains := s.dorkBaidu(ctx)
	add(baiduDomains, "BaiduDork")
	fmt.Printf("  ✅ 百度: %d 个子域名\n", len(baiduDomains))

	fmt.Printf("✅ [SearchDorker] dorking 完成，共发现 %d 个子域名\n", len(results))
	return results
}

// dorkBing 通过 Bing 搜索 site:*.domain.com，翻多页
func (s *SearchDorker) dorkBing(ctx context.Context) []string {
	seen := make(map[string]bool)
	var all []string

	query := fmt.Sprintf("site:*.%s", s.targetDomain)
	// 翻5页，每页10条，最多50个结果
	for page := 1; page <= 5; page++ {
		if ctx.Err() != nil {
			break
		}

		first := (page-1)*10 + 1
		searchURL := fmt.Sprintf("https://www.bing.com/search?q=%s&first=%d&count=10",
			url.QueryEscape(query), first)

		domains := s.fetchAndExtract(ctx, searchURL, "Bing")
		newCount := 0
		for _, d := range domains {
			if !seen[d] {
				seen[d] = true
				all = append(all, d)
				newCount++
			}
		}

		// 没有新结果说明已到末页
		if newCount == 0 {
			break
		}

		// 随机延迟 1-3s，避免被封
		s.randomSleep(1000, 3000)
	}

	return all
}

// dorkBaidu 通过百度搜索 site:domain.com，翻多页
func (s *SearchDorker) dorkBaidu(ctx context.Context) []string {
	seen := make(map[string]bool)
	var all []string

	query := fmt.Sprintf("site:%s", s.targetDomain)
	// 翻5页
	for page := 0; page < 5; page++ {
		if ctx.Err() != nil {
			break
		}

		pn := page * 10
		searchURL := fmt.Sprintf("https://www.baidu.com/s?wd=%s&pn=%d&rn=10",
			url.QueryEscape(query), pn)

		domains := s.fetchAndExtract(ctx, searchURL, "Baidu")
		newCount := 0
		for _, d := range domains {
			if !seen[d] {
				seen[d] = true
				all = append(all, d)
				newCount++
			}
		}

		if newCount == 0 {
			break
		}

		s.randomSleep(1500, 3500)
	}

	return all
}

// fetchAndExtract 请求搜索结果页并提取子域名
func (s *SearchDorker) fetchAndExtract(ctx context.Context, searchURL, engine string) []string {
	req, err := http.NewRequestWithContext(ctx, "GET", searchURL, nil)
	if err != nil {
		return nil
	}

	// 模拟真实浏览器
	req.Header.Set("User-Agent", s.randomUA())
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Connection", "close")

	resp, err := s.client.Do(req)
	if err != nil {
		fmt.Printf("  ⚠️ [%s] 请求失败: %v\n", engine, err)
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode == 429 || resp.StatusCode == 403 {
		fmt.Printf("  ⚠️ [%s] 被限速 (HTTP %d)，停止翻页\n", engine, resp.StatusCode)
		return nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil
	}

	return s.extractDomains(string(body))
}

// extractDomains 从 HTML 文本中提取目标域名的子域名
func (s *SearchDorker) extractDomains(html string) []string {
	if s.domainRegex == nil {
		return nil
	}

	matches := s.domainRegex.FindAllString(html, -1)
	seen := make(map[string]bool)
	var results []string

	for _, m := range matches {
		m = strings.ToLower(m)
		// 必须是子域名（不能等于根域名本身）
		if m == s.targetDomain {
			continue
		}
		if !strings.HasSuffix(m, "."+s.targetDomain) {
			continue
		}
		// 过滤搜索引擎自身的域名
		if strings.Contains(m, "bing.com") || strings.Contains(m, "baidu.com") ||
			strings.Contains(m, "google.com") {
			continue
		}
		if !seen[m] {
			seen[m] = true
			results = append(results, m)
		}
	}

	return results
}

// randomSleep 随机睡眠 minMs~maxMs 毫秒
func (s *SearchDorker) randomSleep(minMs, maxMs int) {
	d := minMs + rand.Intn(maxMs-minMs)
	time.Sleep(time.Duration(d) * time.Millisecond)
}

// randomUA 返回随机 User-Agent
func (s *SearchDorker) randomUA() string {
	uas := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
	}
	return uas[rand.Intn(len(uas))]
}
