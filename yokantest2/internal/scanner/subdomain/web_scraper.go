package subdomain

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/utils"
)

// WebScraper JS和HTTP头子域名提取器
type WebScraper struct {
	client       *http.Client
	concurrency  int
	targetDomain string
	domainRegex  *regexp.Regexp
	scriptRegex  *regexp.Regexp
	progressChan chan ProgressUpdate
	initErr      error
}

// NewWebScraper 创建Web爬取提取器
func NewWebScraper(targetDomain string, concurrency int, timeout time.Duration, progressChan chan ProgressUpdate) *WebScraper {
	if concurrency <= 0 {
		concurrency = 10
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	// 编译子域名匹配正则
	escaped := regexp.QuoteMeta(targetDomain)
	domainPattern := `(?i)([a-zA-Z0-9][-a-zA-Z0-9]*\.)+` + escaped
	domainRegex, _ := regexp.Compile(domainPattern)

	// script标签正则
	scriptRegex, _ := regexp.Compile(`(?i)<script[^>]+src=["']([^"']+)["']`)

	baseTransport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        50,
		MaxIdleConnsPerHost: 10,
	}
	transport, err := utils.CreateManagedHTTPTransport(baseTransport, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassSubdomain,
	})
	client := &http.Client{
		Timeout:   timeout,
		Transport: baseTransport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	if err == nil {
		client.Transport = transport
	}
	return &WebScraper{
		client:       client,
		concurrency:  concurrency,
		targetDomain: strings.ToLower(targetDomain),
		domainRegex:  domainRegex,
		scriptRegex:  scriptRegex,
		progressChan: progressChan,
		initErr:      err,
	}
}

// ScrapeAll 并发爬取所有URL，提取子域名
func (ws *WebScraper) ScrapeAll(ctx context.Context, urls []string) []SubdomainResult {
	if ws.initErr != nil {
		fmt.Printf("⚠️ WebScraper代理初始化失败: %v\n", ws.initErr)
		return nil
	}
	fmt.Printf("🕷️ 开始JS/Header爬取: %d 个URL\n", len(urls))

	seen := sync.Map{}
	var mu sync.Mutex
	var results []SubdomainResult
	var wg sync.WaitGroup
	sem := make(chan struct{}, ws.concurrency)

	for _, url := range urls {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			scraped := ws.scrapeURL(ctx, u)
			for _, r := range scraped {
				if _, loaded := seen.LoadOrStore(r.Domain, true); !loaded {
					mu.Lock()
					results = append(results, r)
					mu.Unlock()
				}
			}
		}(url)
	}

	wg.Wait()
	fmt.Printf("✅ JS/Header爬取完成，发现 %d 个子域名\n", len(results))
	return results
}

// scrapeURL 爬取单个URL，提取子域名
func (ws *WebScraper) scrapeURL(ctx context.Context, url string) []SubdomainResult {
	var results []SubdomainResult
	seen := make(map[string]bool)

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; YokanScanner/1.0)")

	resp, err := ws.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	// 1. 从HTTP头提取子域名
	headerDomains := ws.extractFromHeaders(resp.Header)
	for _, d := range headerDomains {
		if !seen[d] {
			seen[d] = true
			results = append(results, SubdomainResult{
				Domain: d, Source: "CSPHeader", Timestamp: time.Now(),
			})
		}
	}

	// 2. 读取HTML内容（限制10MB）
	body, err := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	if err != nil {
		return results
	}

	// 3. 从HTML中提取子域名和JS URL
	htmlDomains, jsURLs := ws.extractFromHTML(string(body), url)
	for _, d := range htmlDomains {
		if !seen[d] {
			seen[d] = true
			results = append(results, SubdomainResult{
				Domain: d, Source: "JSCrawl", Timestamp: time.Now(),
			})
		}
	}

	// 4. 爬取JS文件提取子域名（最多20个JS文件）
	maxJS := 20
	if len(jsURLs) < maxJS {
		maxJS = len(jsURLs)
	}
	for _, jsURL := range jsURLs[:maxJS] {
		jsDomains := ws.extractFromJS(ctx, jsURL)
		for _, d := range jsDomains {
			if !seen[d] {
				seen[d] = true
				results = append(results, SubdomainResult{
					Domain: d, Source: "JSCrawl", Timestamp: time.Now(),
				})
			}
		}
	}

	return results
}

// extractFromHeaders 从HTTP响应头提取子域名
func (ws *WebScraper) extractFromHeaders(headers http.Header) []string {
	var domains []string

	// CSP头: Content-Security-Policy
	if csp := headers.Get("Content-Security-Policy"); csp != "" {
		domains = append(domains, ws.matchSubdomains(csp)...)
	}
	// CSP Report-Only
	if csp := headers.Get("Content-Security-Policy-Report-Only"); csp != "" {
		domains = append(domains, ws.matchSubdomains(csp)...)
	}
	// CORS头
	if origin := headers.Get("Access-Control-Allow-Origin"); origin != "" {
		domains = append(domains, ws.matchSubdomains(origin)...)
	}
	// 重定向Location
	if loc := headers.Get("Location"); loc != "" {
		domains = append(domains, ws.matchSubdomains(loc)...)
	}

	return domains
}

// extractFromHTML 从HTML中提取子域名和JS文件URL
func (ws *WebScraper) extractFromHTML(html string, baseURL string) (subdomains []string, jsURLs []string) {
	// 提取内联子域名
	subdomains = ws.matchSubdomains(html)

	// 提取script src
	matches := ws.scriptRegex.FindAllStringSubmatch(html, -1)
	for _, m := range matches {
		if len(m) >= 2 {
			jsURL := m[1]
			// 处理相对URL
			if strings.HasPrefix(jsURL, "//") {
				jsURL = "https:" + jsURL
			} else if strings.HasPrefix(jsURL, "/") {
				jsURL = baseURL + jsURL
			} else if !strings.HasPrefix(jsURL, "http") {
				jsURL = baseURL + "/" + jsURL
			}
			jsURLs = append(jsURLs, jsURL)
		}
	}

	return subdomains, jsURLs
}

// extractFromJS 爬取JS文件并提取子域名
func (ws *WebScraper) extractFromJS(ctx context.Context, jsURL string) []string {
	req, err := http.NewRequestWithContext(ctx, "GET", jsURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; YokanScanner/1.0)")

	resp, err := ws.client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	// 限制5MB
	body, err := io.ReadAll(io.LimitReader(resp.Body, 5*1024*1024))
	if err != nil {
		return nil
	}

	return ws.matchSubdomains(string(body))
}

// matchSubdomains 正则匹配目标域名的子域名
func (ws *WebScraper) matchSubdomains(text string) []string {
	if ws.domainRegex == nil {
		return nil
	}

	matches := ws.domainRegex.FindAllString(text, -1)
	seen := make(map[string]bool)
	var results []string

	for _, m := range matches {
		m = strings.ToLower(m)
		// 必须以目标域名结尾
		if !strings.HasSuffix(m, ws.targetDomain) {
			continue
		}
		if !seen[m] {
			seen[m] = true
			results = append(results, m)
		}
	}
	return results
}
