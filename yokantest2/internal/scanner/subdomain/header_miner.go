package subdomain

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"yokantest2/internal/utils"
)

// HeaderMiner 从HTTP响应头深度挖掘子域名
// 覆盖的头部：CSP、CORS、Location、Link、Set-Cookie、X-Frame-Options、
// Strict-Transport-Security、X-Forwarded-Host、Via、Server、X-Powered-By
type HeaderMiner struct {
	client       *http.Client
	concurrency  int
	targetDomain string
	domainRegex  *regexp.Regexp
	progressChan chan ProgressUpdate
	initErr      error
}

// NewHeaderMiner 创建响应头挖掘器
func NewHeaderMiner(targetDomain string, concurrency int, timeout time.Duration, progressChan chan ProgressUpdate) *HeaderMiner {
	if concurrency <= 0 {
		concurrency = 20
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	escaped := regexp.QuoteMeta(targetDomain)
	// 匹配任意子域名（包括多级）
	domainRegex, _ := regexp.Compile(`(?i)([a-zA-Z0-9][-a-zA-Z0-9]*\.)+` + escaped)

	baseTransport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 20,
		DisableKeepAlives:   true,
	}
	transport, err := utils.CreateManagedHTTPTransport(baseTransport, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassSubdomain,
	})
	client := &http.Client{
		Timeout:   timeout,
		Transport: baseTransport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// 不跟随重定向，直接拿 Location 头
			return http.ErrUseLastResponse
		},
	}
	if err == nil {
		client.Transport = transport
	}
	return &HeaderMiner{
		client:       client,
		concurrency:  concurrency,
		targetDomain: strings.ToLower(targetDomain),
		domainRegex:  domainRegex,
		progressChan: progressChan,
		initErr:      err,
	}
}

// MineAll 并发对所有 URL 做 HEAD/GET 请求，从响应头提取子域名
func (m *HeaderMiner) MineAll(ctx context.Context, urls []string) []SubdomainResult {
	if m.initErr != nil {
		fmt.Printf("⚠️ HeaderMiner代理初始化失败: %v\n", m.initErr)
		return nil
	}
	fmt.Printf("🔎 [HeaderMiner] 开始响应头挖掘: %d 个URL\n", len(urls))

	seen := sync.Map{}
	var mu sync.Mutex
	var results []SubdomainResult
	var wg sync.WaitGroup
	sem := make(chan struct{}, m.concurrency)

	for _, u := range urls {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(url string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			found := m.mineURL(ctx, url)
			for _, r := range found {
				if _, loaded := seen.LoadOrStore(r.Domain, true); !loaded {
					mu.Lock()
					results = append(results, r)
					mu.Unlock()
				}
			}
		}(u)
	}

	wg.Wait()
	fmt.Printf("✅ [HeaderMiner] 响应头挖掘完成，发现 %d 个子域名\n", len(results))
	return results
}

// mineURL 对单个 URL 发起请求并从所有响应头提取子域名
func (m *HeaderMiner) mineURL(ctx context.Context, url string) []SubdomainResult {
	var results []SubdomainResult
	seen := make(map[string]bool)

	addDomain := func(d, source string) {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" && !seen[d] {
			seen[d] = true
			results = append(results, SubdomainResult{
				Domain: d, Source: source, IsActive: false, Timestamp: time.Now(),
			})
		}
	}

	// 先发 HEAD，快速拿头部
	req, err := http.NewRequestWithContext(ctx, "HEAD", url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	req.Header.Set("Accept", "*/*")

	resp, err := m.client.Do(req)
	if err != nil {
		// HEAD 失败则尝试 GET
		req2, err2 := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err2 != nil {
			return nil
		}
		req2.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
		resp, err = m.client.Do(req2)
		if err != nil {
			return nil
		}
	}
	defer resp.Body.Close()

	m.extractFromAllHeaders(resp.Header, addDomain)
	return results
}

// extractFromAllHeaders 从所有响应头提取子域名
func (m *HeaderMiner) extractFromAllHeaders(headers http.Header, add func(string, string)) {
	// CSP — 最丰富的来源，connect-src/script-src/img-src 里经常有内部域名
	for _, key := range []string{
		"Content-Security-Policy",
		"Content-Security-Policy-Report-Only",
	} {
		if val := headers.Get(key); val != "" {
			for _, d := range m.matchDomains(val) {
				add(d, "CSP")
			}
		}
	}

	// CORS
	if val := headers.Get("Access-Control-Allow-Origin"); val != "" {
		for _, d := range m.matchDomains(val) {
			add(d, "CORS")
		}
	}

	// 重定向目标
	if val := headers.Get("Location"); val != "" {
		for _, d := range m.matchDomains(val) {
			add(d, "Redirect")
		}
	}

	// Link 头（preload/prefetch 经常指向 CDN 子域名）
	if val := headers.Get("Link"); val != "" {
		for _, d := range m.matchDomains(val) {
			add(d, "LinkHeader")
		}
	}

	// Set-Cookie domain 属性
	for _, cookie := range headers["Set-Cookie"] {
		for _, part := range strings.Split(cookie, ";") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(strings.ToLower(part), "domain=") {
				cookieDomain := strings.TrimPrefix(strings.ToLower(part), "domain=")
				cookieDomain = strings.TrimPrefix(cookieDomain, ".")
				for _, d := range m.matchDomains(cookieDomain) {
					add(d, "CookieDomain")
				}
			}
		}
	}

	// X-Frame-Options: ALLOW-FROM
	if val := headers.Get("X-Frame-Options"); val != "" {
		for _, d := range m.matchDomains(val) {
			add(d, "XFrameOptions")
		}
	}

	// Via 头（代理链）
	if val := headers.Get("Via"); val != "" {
		for _, d := range m.matchDomains(val) {
			add(d, "Via")
		}
	}

	// X-Forwarded-Host
	if val := headers.Get("X-Forwarded-Host"); val != "" {
		for _, d := range m.matchDomains(val) {
			add(d, "XForwardedHost")
		}
	}

	// Strict-Transport-Security includeSubDomains 不含域名，但 max-age 后面有时有 preload 域名
	// 主要看 report-uri
	if val := headers.Get("Strict-Transport-Security"); val != "" {
		for _, d := range m.matchDomains(val) {
			add(d, "HSTS")
		}
	}

	// Report-To / NEL（Network Error Logging）— 经常包含内部上报域名
	for _, key := range []string{"Report-To", "NEL"} {
		if val := headers.Get(key); val != "" {
			for _, d := range m.matchDomains(val) {
				add(d, "ReportTo")
			}
		}
	}

	// Alt-Svc（HTTP/3 备用服务，可能指向不同子域名）
	if val := headers.Get("Alt-Svc"); val != "" {
		for _, d := range m.matchDomains(val) {
			add(d, "AltSvc")
		}
	}
}

// matchDomains 从文本中提取属于目标域名的子域名
func (m *HeaderMiner) matchDomains(text string) []string {
	if m.domainRegex == nil {
		return nil
	}
	matches := m.domainRegex.FindAllString(text, -1)
	seen := make(map[string]bool)
	var results []string
	for _, match := range matches {
		match = strings.ToLower(match)
		if strings.HasSuffix(match, "."+m.targetDomain) || match == m.targetDomain {
			if !seen[match] {
				seen[match] = true
				results = append(results, match)
			}
		}
	}
	return results
}
