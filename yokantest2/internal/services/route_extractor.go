package services

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
)

// RouteExtractor 专用路由提取器（深度分析 JS Bundle）
type RouteExtractor struct {
	httpClient      *http.Client
	analyzedJSFiles map[string]bool   // 🔥 记录已分析的JS文件，防止重复和无限递归
	discoveredJS    map[string]bool   // 🔥 全局JS池：记录所有发现的JS文件URL（用于去重）
	jsFileSizes     map[string]int64  // 🔥 记录JS文件的大小
	jsDepth         map[string]int    // 🔥 记录JS文件的递归深度
	verifiedJSDirs  map[string]bool   // 🔥 已验证存在的JS目录路径（用于智能拼接chunk）
	jsFailReasons   map[string]string // 🔥🔥🔥 新增：记录JS文件分析失败的原因
	targetHost      string            // 🔥 目标站点的host（用于拼接路由）
	mu              sync.Mutex        // 并发访问保护
	maxJSDepth      int               // 🔥 最大JS递归深度
	maxJSFiles      int               // 🔥 最大分析JS文件数
}

type RouteEvidence struct {
	Path         string `json:"path"`
	Source       string `json:"source"`
	SourceURL    string `json:"source_url,omitempty"`
	EvidenceType string `json:"evidence_type,omitempty"`
	Context      string `json:"context,omitempty"`
}

type sourceMapPayload struct {
	Sources        []string `json:"sources"`
	SourcesContent []string `json:"sourcesContent"`
}

// NewRouteExtractor 创建路由提取器
func NewRouteExtractor(client *http.Client) *RouteExtractor {
	return &RouteExtractor{
		httpClient:      client,
		analyzedJSFiles: make(map[string]bool),   // 初始化已分析文件map
		discoveredJS:    make(map[string]bool),   // 🔥 初始化全局JS池
		jsFileSizes:     make(map[string]int64),  // 初始化文件大小map
		jsDepth:         make(map[string]int),    // 初始化深度map
		verifiedJSDirs:  make(map[string]bool),   // 🔥 初始化已验证JS目录
		jsFailReasons:   make(map[string]string), // 🔥🔥🔥 初始化失败原因map
		maxJSDepth:      10,                      // 🔥 最大递归10层JS（增加深度）
		maxJSFiles:      5000,                    // 🔥🔥🔥 增加到5000个JS文件（确保不会因为数量限制而跳过）
	}
}

// ExtractRoutes 提取所有路由（主入口）
func (re *RouteExtractor) ExtractRoutes(ctx context.Context, targetURL string) []string {
	fmt.Printf("  🔍 深度路由提取开始...\n")

	allRoutes := make(map[string]bool)
	var mu sync.Mutex

	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return []string{}
	}

	// 🔥 保存目标站点的host
	re.targetHost = parsedURL.Host

	// 1. 首先获取页面 HTML，并跟随重定向
	htmlContent, finalURL := re.fetchHTMLWithRedirect(ctx, targetURL)
	if htmlContent == "" {
		return []string{}
	}

	// 更新 parsedURL 为最终 URL
	if finalURL != targetURL {
		fmt.Printf("    🔄 检测到重定向: %s → %s\n", targetURL, finalURL)
		parsedURL, _ = url.Parse(finalURL)
	}

	// 2. 提取所有 JS 文件 URL（针对 HTML 页面）
	jsFiles := re.extractJSFiles(htmlContent, parsedURL)
	fmt.Printf("    📦 发现 JS 文件: %d 个\n", len(jsFiles))

	// 🔥 2.1. 将初始发现的JS文件加入全局JS池，防止后续重复发现
	re.mu.Lock()
	for _, jsURL := range jsFiles {
		re.discoveredJS[jsURL] = true
	}
	re.mu.Unlock()

	// 2.2. 把 JS 文件本身的路径也加入结果（JS 文件也是可访问的资源）
	for _, jsURL := range jsFiles {
		if parsedJSURL, err := url.Parse(jsURL); err == nil {
			// 只添加同域的 JS 文件路径
			if parsedJSURL.Host == parsedURL.Host || parsedJSURL.Host == "" {
				jsPath := parsedJSURL.Path
				if jsPath != "" && jsPath != "/" {
					mu.Lock()
					allRoutes[jsPath] = true
					mu.Unlock()
				}
			}
		}
	}

	// 2.3. 如果最终 URL 本身就是一个 JS 文件（例如直接以 JS 资源作为扫描入口），
	//      也需要对这个 JS 做深度分析，从中提取出更多嵌套的 JS 和路由/端点。
	if strings.HasSuffix(strings.ToLower(parsedURL.Path), ".js") {
		fmt.Printf("    🎯 入口即 JS 文件，直接分析: %s\n", parsedURL.String())

		// 入口 JS 本身的路径也加入结果列表
		if parsedURL.Path != "" && parsedURL.Path != "/" {
			mu.Lock()
			allRoutes[parsedURL.Path] = true
			mu.Unlock()
		}

		jsRoutes := re.analyzeJSFile(ctx, parsedURL.String())
		mu.Lock()
		for _, r := range jsRoutes {
			allRoutes[r] = true
		}
		mu.Unlock()
	}

	// 3. 并发分析每个 JS 文件
	var wg sync.WaitGroup
	semaphore := make(chan struct{}, 20) // 提升并发数，加快大规模 JS 分析

	for _, jsURL := range jsFiles {
		wg.Add(1)
		semaphore <- struct{}{}

		go func(jsFileURL string) {
			defer wg.Done()
			defer func() { <-semaphore }()

			// 🔥 修复：从深度1开始，而不是0，这样递归深度统计才正确
			routes := re.analyzeJSFileWithDepth(ctx, jsFileURL, 1)
			mu.Lock()
			for _, r := range routes {
				allRoutes[r] = true
			}
			mu.Unlock()
		}(jsURL)
	}

	wg.Wait()

	// 4. 额外检测：Nuxt.js payload.json
	if strings.Contains(htmlContent, "nuxt") || strings.Contains(htmlContent, "_nuxt") {
		fmt.Printf("    🎯 检测到 Nuxt.js，尝试获取 payload.json\n")
		nuxtRoutes := re.extractNuxtRoutes(ctx, parsedURL)
		for _, r := range nuxtRoutes {
			allRoutes[r] = true
		}
	}

	// 5. 额外检测：Next.js _buildManifest.js
	if strings.Contains(htmlContent, "next") || strings.Contains(htmlContent, "_next") {
		fmt.Printf("    🎯 检测到 Next.js，尝试获取 buildManifest\n")
		nextRoutes := re.extractNextRoutes(ctx, parsedURL)
		for _, r := range nextRoutes {
			allRoutes[r] = true
		}
	}

	// 6. 直接从 HTML 中提取路由配置（Vue Router、React Router）
	htmlRoutes := re.extractRoutesFromHTML(htmlContent)
	for _, r := range htmlRoutes {
		allRoutes[r] = true
	}

	// 🔥🔥🔥 关键修复:标准化所有路由,拼接相对路径和绝对路径到目标站点
	result := make([]string, 0, len(allRoutes))
	for route := range allRoutes {
		normalizedRoute := re.normalizeRoute(route, parsedURL)
		if normalizedRoute != "" {
			result = append(result, normalizedRoute)
		}
	}

	// 🔥 输出JS分析统计
	re.mu.Lock()
	jsCount := len(re.analyzedJSFiles)
	discoveredCount := len(re.discoveredJS) // 🔥 全局JS池大小
	var totalJSSize int64
	for _, size := range re.jsFileSizes {
		totalJSSize += size
	}
	maxDepthReached := 0
	for _, d := range re.jsDepth {
		if d > maxDepthReached {
			maxDepthReached = d
		}
	}

	// 🔥🔥🔥 新增：找出未分析的JS文件
	unanalyzedJS := make([]string, 0)
	for jsURL := range re.discoveredJS {
		if !re.analyzedJSFiles[jsURL] {
			unanalyzedJS = append(unanalyzedJS, jsURL)
		}
	}
	re.mu.Unlock()

	fmt.Printf("    📊 JS分析统计: 发现 %d 个JS, 分析 %d 个, 总大小 %.2f MB, 最大递归深度 %d\n",
		discoveredCount, jsCount, float64(totalJSSize)/(1024*1024), maxDepthReached)

	// 🔥🔥🔥 如果有未分析的JS，输出详细列表和失败原因
	if len(unanalyzedJS) > 0 {
		fmt.Printf("    ⚠️ 未分析的JS文件 (%d个):\n", len(unanalyzedJS))
		for i, jsURL := range unanalyzedJS {
			reason := re.jsFailReasons[jsURL]
			if reason == "" {
				reason = "未知原因（可能超过最大文件数或递归深度限制）"
			}
			fmt.Printf("      %d. %s\n         原因: %s\n", i+1, jsURL, reason)
		}
	}
	fmt.Printf("    ✅ 总共提取路由: %d 条\n", len(result))
	fmt.Printf("    🔧 [智能路径处理] 开始处理 %d 条原始路径...\n", len(allRoutes))
	return result
}

// ExtractRouteEvidence 提取带来源证据的路由候选。
//
// ExtractRoutes 继续保持旧接口只返回路径；这个增强接口用于文件泄漏工具的“路由情报层”，
// 保存 JS、SourceMap、HTML、iframe 等来源上下文，避免候选路由被后续泄漏验证过滤吞掉。
func (re *RouteExtractor) ExtractRouteEvidence(ctx context.Context, targetURL string) []RouteEvidence {
	fmt.Printf("  🔍 深度路由证据提取开始...\n")

	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return nil
	}
	re.targetHost = parsedURL.Host

	htmlContent, finalURL := re.fetchHTMLWithRedirect(ctx, targetURL)
	if htmlContent == "" {
		return nil
	}
	if finalURL != "" && finalURL != targetURL {
		if finalParsed, err := url.Parse(finalURL); err == nil {
			parsedURL = finalParsed
		}
	}

	var (
		mu       sync.Mutex
		evidence []RouteEvidence
		seen     = make(map[string]bool)
	)
	add := func(pathValue, source, sourceURL, evidenceType, contextText string) {
		pathValue = strings.TrimSpace(pathValue)
		if pathValue == "" {
			return
		}
		normalized := re.normalizeRoute(pathValue, parsedURL)
		if normalized == "" || !re.isValidRoute(pathValue) && !re.isValidRoute(normalized) {
			return
		}
		key := source + "\x00" + normalized
		mu.Lock()
		defer mu.Unlock()
		if seen[key] {
			return
		}
		seen[key] = true
		if len(contextText) > 300 {
			contextText = contextText[:300]
		}
		evidence = append(evidence, RouteEvidence{
			Path:         normalized,
			Source:       source,
			SourceURL:    sourceURL,
			EvidenceType: evidenceType,
			Context:      contextText,
		})
	}

	for _, route := range re.extractRoutesFromHTML(htmlContent) {
		add(route, "html_route", finalURL, "html", "")
	}

	jsFiles := re.extractJSFiles(htmlContent, parsedURL)
	if strings.HasSuffix(strings.ToLower(parsedURL.Path), ".js") {
		jsFiles = append(jsFiles, parsedURL.String())
	}

	var wg sync.WaitGroup
	semaphore := make(chan struct{}, 20)
	for _, jsURL := range uniqueStrings(jsFiles) {
		jsURL := jsURL
		wg.Add(1)
		semaphore <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-semaphore }()

			routes := re.analyzeJSFileWithDepth(ctx, jsURL, 1)
			for _, route := range routes {
				add(route, "js_route", jsURL, "bundle", "")
			}
		}()
	}
	wg.Wait()

	fmt.Printf("    ✅ 路由证据提取完成: %d 条\n", len(evidence))
	return evidence
}

// FetchHTML 公开版本：获取HTML内容并跟随重定向
// 🔥 供外部调用（如阶段0深度JS发现），内部委托给fetchHTMLWithRedirect
func (re *RouteExtractor) FetchHTML(ctx context.Context, targetURL string) (string, string) {
	return re.fetchHTMLWithRedirect(ctx, targetURL)
}

// fetchHTMLWithRedirect 获取 HTML 内容并跟随重定向（包括 meta refresh）
// 🔥 只跟随同域名内部重定向，不跳转到外部域名
func (re *RouteExtractor) fetchHTMLWithRedirect(ctx context.Context, targetURL string) (string, string) {
	finalURL := targetURL
	maxRedirects := 10 // 🔥 增加最大重定向次数

	// 🔥 解析原始域名，用于同域名检查
	originalParsed, err := url.Parse(targetURL)
	if err != nil {
		return "", finalURL
	}
	originalHost := originalParsed.Host

	for i := 0; i < maxRedirects; i++ {
		req, err := http.NewRequestWithContext(ctx, "GET", finalURL, nil)
		if err != nil {
			return "", finalURL
		}

		// 🔥 设置请求头，模拟浏览器
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Encoding", "gzip, deflate, br") // 🔥 关键：当Transport.DisableCompression=true时需要手动设置
		req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")

		resp, err := re.httpClient.Do(req)
		if err != nil {
			return "", finalURL
		}

		// 🔥 检查 HTTP 重定向后的最终 URL（只接受同域名）
		if resp.Request != nil && resp.Request.URL != nil {
			newURL := resp.Request.URL.String()
			if newURL != finalURL {
				// 🔥 检查是否同域名
				if resp.Request.URL.Host == originalHost {
					fmt.Printf("    🔄 HTTP 重定向 (同域): %s → %s\n", finalURL, newURL)
					finalURL = newURL
				} else {
					fmt.Printf("    ⚠️ 跳过外部重定向: %s (外部域名: %s)\n", newURL, resp.Request.URL.Host)
				}
			}
		}

		body, err := io.ReadAll(resp.Body)
		resp.Body.Close() // 立即关闭

		if err != nil {
			return "", finalURL
		}

		// 🔥 关键修复：智能解压响应体（支持gzip/brotli/deflate等）
		// 当Transport设置DisableCompression=true时，Go不会自动解压
		// 但服务器可能仍然返回压缩内容
		htmlContent, decompErr := decompressContent(body, resp.Header.Get("Content-Encoding"), finalURL)
		if decompErr != nil {
			// 解压失败，尝试直接使用原始内容
			htmlContent = string(body)
		}

		// 检查是否有 meta refresh 重定向
		// <meta http-equiv="refresh" content="0; url=/financial">
		metaRefreshPattern := regexp.MustCompile(`(?i)<meta[^>]+http-equiv=["']?refresh["']?[^>]+content=["']?[^"']*url=([^"'\s>]+)`)
		matches := metaRefreshPattern.FindStringSubmatch(htmlContent)

		if len(matches) > 1 {
			redirectURL := strings.TrimSpace(matches[1])
			// 解析为绝对 URL
			if parsedBase, err := url.Parse(finalURL); err == nil {
				if parsedRedirect, err := url.Parse(redirectURL); err == nil {
					resolvedURL := parsedBase.ResolveReference(parsedRedirect)
					// 🔥 检查是否同域名
					if resolvedURL.Host == originalHost || resolvedURL.Host == "" {
						newFinalURL := resolvedURL.String()
						fmt.Printf("    🔄 Meta Refresh 重定向 (同域): %s → %s\n", finalURL, newFinalURL)
						finalURL = newFinalURL
						continue // 跟随重定向
					} else {
						fmt.Printf("    ⚠️ 跳过外部 Meta Refresh: %s (外部域名: %s)\n", resolvedURL.String(), resolvedURL.Host)
					}
				}
			}
		}

		// 没有 JS 重定向，返回当前内容
		return htmlContent, finalURL
	}

	// 超过最大重定向次数
	fmt.Printf("    ⚠️ 超过最大重定向次数 (%d)\n", maxRedirects)
	return "", finalURL
}

// extractJSFiles 从 HTML 中提取所有 JS 文件 URL
// 🔥 收集所有JS文件（包括CDN），从中提取路由拼接到目标站点
func (re *RouteExtractor) extractJSFiles(htmlContent string, baseURL *url.URL) []string {
	jsFiles := make([]string, 0)
	seen := make(map[string]bool)

	// 打印 HTML 前 500 字符用于调试
	fmt.Printf("    🔍 HTML 预览（前500字符）:\n")
	previewLen := 500
	if len(htmlContent) < previewLen {
		previewLen = len(htmlContent)
	}
	fmt.Printf("    %s\n\n", htmlContent[:previewLen])

	// 多种 script 标签匹配模式
	patterns := []*regexp.Regexp{
		// 标准格式: <script src="...">
		regexp.MustCompile(`<script[^>]+src=["']([^"']+)["']`),
		// 无引号: <script src=...>
		regexp.MustCompile(`<script[^>]+src=([^\s>]+)`),
		// type 属性在前: <script type="..." src="...">
		regexp.MustCompile(`<script[^>]*type="[^"]*"[^>]*src=["']([^"']+)["']`),
		// module 类型: <script type="module" src="...">
		regexp.MustCompile(`<script[^>]*type=["']module["'][^>]*src=["']([^"']+)["']`),
	}

	for _, pattern := range patterns {
		matches := pattern.FindAllStringSubmatch(htmlContent, -1)
		for _, match := range matches {
			if len(match) > 1 {
				src := strings.TrimSpace(match[1])
				if src == "" || src == "#" {
					continue
				}

				// 🔥 智能处理不同类型的URL
				fullURL := re.resolveJSURL(src, baseURL)
				if fullURL == "" {
					continue
				}

				// 🔥 收集所有JS文件（包括CDN）
				if !seen[fullURL] && strings.HasSuffix(strings.ToLower(fullURL), ".js") {
					jsFiles = append(jsFiles, fullURL)
					seen[fullURL] = true
					fmt.Printf("      ✓ 发现 JS: %s\n", fullURL)
				}
			}
		}
	}

	// 额外：查找内联的 JS URL（某些框架会动态加载）
	inlinePattern := regexp.MustCompile(`["']([^"']+\.js)["']`)
	inlineMatches := inlinePattern.FindAllStringSubmatch(htmlContent, -1)

	for _, match := range inlineMatches {
		if len(match) > 1 {
			src := match[1]
			// 🔥 必须是路径（以 / 开头）、协议相对URL（以 // 开头）或完整 URL
			if strings.HasPrefix(src, "/") || strings.HasPrefix(src, "http") || strings.HasPrefix(src, "//") {
				fullURL := re.resolveJSURL(src, baseURL)
				if fullURL == "" {
					continue
				}

				// 🔥 收集所有JS（包括CDN）
				if !seen[fullURL] {
					jsFiles = append(jsFiles, fullURL)
					seen[fullURL] = true
					fmt.Printf("      ✓ 发现内联 JS: %s\n", fullURL)
				}
			}
		}
	}

	return jsFiles
}

// resolveJSURL 智能解析 JS URL
// 🔥 支持：相对路径、绝对路径、协议相对URL、完整URL
func (re *RouteExtractor) resolveJSURL(src string, baseURL *url.URL) string {
	src = strings.TrimSpace(src)
	if src == "" {
		return ""
	}

	// 🔥 协议相对URL（如 //cdn.example.com/app.js）
	if strings.HasPrefix(src, "//") {
		return baseURL.Scheme + ":" + src
	}

	// 🔥 完整URL
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		return src
	}

	// 🔥 相对路径，解析为绝对URL
	if absURL, err := url.Parse(src); err == nil {
		resolved := baseURL.ResolveReference(absURL)
		return resolved.String()
	}

	return ""
}

// analyzeJSFile 深度分析单个 JS 文件（递归提取嵌套的JS）
func (re *RouteExtractor) analyzeJSFile(ctx context.Context, jsURL string) []string {
	return re.analyzeJSFileWithDepth(ctx, jsURL, 0)
}

// analyzeJSFileWithDepth 带深度控制的JS分析
func (re *RouteExtractor) analyzeJSFileWithDepth(ctx context.Context, jsURL string, depth int) []string {
	routes := make([]string, 0)

	// 🔥 检查递归深度
	if depth > re.maxJSDepth {
		reason := fmt.Sprintf("超过最大递归深度: %d", re.maxJSDepth)
		re.mu.Lock()
		re.jsFailReasons[jsURL] = reason
		re.mu.Unlock()
		return routes
	}

	// 🔥 检查是否已分析过此JS文件，防止无限递归（A->B->A 死循环）
	re.mu.Lock()
	if re.analyzedJSFiles[jsURL] {
		re.mu.Unlock()
		return routes // 已分析过，直接返回，防止死循环
	}
	// 🔥 检查是否超过最大文件数
	if len(re.analyzedJSFiles) >= re.maxJSFiles {
		reason := fmt.Sprintf("超过最大文件数限制: %d", re.maxJSFiles)
		re.jsFailReasons[jsURL] = reason
		re.mu.Unlock()
		return routes
	}
	// 🔥 先标记为已发现，防止重复处理
	re.discoveredJS[jsURL] = true // 🔥 加入全局JS池
	// 🔥 只有当新深度更大时才更新（确保记录最大深度）
	if existingDepth, exists := re.jsDepth[jsURL]; !exists || depth > existingDepth {
		re.jsDepth[jsURL] = depth
	}
	re.mu.Unlock()

	// 🔥 创建请求并设置请求头
	req, err := http.NewRequestWithContext(ctx, "GET", jsURL, nil)
	if err != nil {
		reason := fmt.Sprintf("请求创建失败: %v", err)
		fmt.Printf("      ❌ JS请求创建失败: %s - %v\n", jsURL, err)
		re.mu.Lock()
		re.jsFailReasons[jsURL] = reason
		re.mu.Unlock()
		return routes
	}

	// 🔥 设置完整的浏览器请求头，避免被服务器拒绝
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	req.Header.Set("Accept-Encoding", "gzip, deflate, br") // 🔥 支持gzip压缩
	req.Header.Set("Referer", jsURL)                       // 🔥 设置 Referer 为当前 JS URL

	resp, err := re.httpClient.Do(req)
	if err != nil {
		reason := fmt.Sprintf("HTTP请求失败: %v", err)
		fmt.Printf("      ❌ JS请求失败: %s - %v\n", jsURL, err)
		re.mu.Lock()
		re.jsFailReasons[jsURL] = reason
		re.mu.Unlock()
		return routes
	}
	defer resp.Body.Close()

	// 🔥 检查响应状态码，只有成功才继续分析
	if resp.StatusCode != 200 {
		reason := fmt.Sprintf("状态码非200: %d", resp.StatusCode)
		fmt.Printf("      ⚠️ JS响应非200: %s - %d\n", jsURL, resp.StatusCode)
		re.mu.Lock()
		re.jsFailReasons[jsURL] = reason
		re.mu.Unlock()
		return routes
	}

	// 🔥🔥🔥 添加大小限制，防止超大JS文件导致内存溢出（最大50MB）
	const maxJSSize = 50 * 1024 * 1024 // 50MB
	limitedReader := io.LimitReader(resp.Body, maxJSSize)
	body, err := io.ReadAll(limitedReader)
	if err != nil {
		reason := fmt.Sprintf("读取响应体失败: %v", err)
		fmt.Printf("      ❌ JS读取失败: %s - %v\n", jsURL, err)
		re.mu.Lock()
		re.jsFailReasons[jsURL] = reason
		re.mu.Unlock()
		return routes
	}

	// 🔥 检查是否达到大小限制
	if int64(len(body)) >= maxJSSize {
		reason := fmt.Sprintf("JS文件过大: %d bytes (限制: %d MB)", len(body), maxJSSize/(1024*1024))
		fmt.Printf("      ⚠️ JS文件过大: %s - %d bytes\n", jsURL, len(body))
		re.mu.Lock()
		re.jsFailReasons[jsURL] = reason
		re.mu.Unlock()
		return routes
	}

	// 🔥🔥🔥 关键修复：智能检测并解压所有常见压缩格式
	jsContent, decompressErr := decompressContent(body, resp.Header.Get("Content-Encoding"), jsURL)
	if decompressErr != nil {
		reason := fmt.Sprintf("解压失败: %v", decompressErr)
		fmt.Printf("      ❌ JS解压失败: %s - %v\n", jsURL, decompressErr)
		re.mu.Lock()
		re.jsFailReasons[jsURL] = reason
		re.mu.Unlock()
		return routes
	}

	// 🔥 只有成功获取内容后才标记为已分析
	re.mu.Lock()
	re.analyzedJSFiles[jsURL] = true // 标记为已分析
	// 🔥 记录已验证存在的JS目录路径（用于智能拼接chunk）
	if parsedJSURL, err := url.Parse(jsURL); err == nil {
		if idx := strings.LastIndex(parsedJSURL.Path, "/"); idx >= 0 {
			jsDir := parsedJSURL.Scheme + "://" + parsedJSURL.Host + parsedJSURL.Path[:idx+1]
			re.verifiedJSDirs[jsDir] = true
			fmt.Printf("      📂 记录已验证JS目录: %s\n", jsDir)
		}
	}
	re.mu.Unlock()

	// 🔥 记录JS文件大小（使用解压后的大小）
	contentSize := int64(len(jsContent))
	re.mu.Lock()
	re.jsFileSizes[jsURL] = contentSize
	re.mu.Unlock()

	// 🔥 检查内容是否为空或太小（可能是错误页面）
	if len(jsContent) < 50 {
		reason := fmt.Sprintf("内容太小: %d bytes", len(jsContent))
		fmt.Printf("      ⚠️ JS内容太小: %s - %d bytes\n", jsURL, len(jsContent))
		re.mu.Lock()
		re.jsFailReasons[jsURL] = reason
		re.mu.Unlock()
		return routes
	}

	// 🔥 简单检查是否是有效的 JS 内容（不是 HTML 错误页面）
	if strings.Contains(jsContent, "<!DOCTYPE") || strings.Contains(jsContent, "<html") {
		reason := "返回HTML错误页面"
		fmt.Printf("      ⚠️ JS返回HTML页面: %s\n", jsURL)
		re.mu.Lock()
		re.jsFailReasons[jsURL] = reason
		re.mu.Unlock()
		return routes
	}

	fmt.Printf("      ✅ JS分析成功: %s (%d bytes)\n", jsURL, len(jsContent))

	// 🔥 检测是否为路由定义文件（优先深度分析）
	if looksLikeRouterSource(jsURL, jsContent) {
		fmt.Printf("      🗺️ 检测到路由文件: %s\n", jsURL)
	}

	// 🔥 新增：提取当前JS中import/require的其他JS文件
	nestedJSFiles := re.extractNestedJSFiles(jsContent, jsURL)
	if len(nestedJSFiles) > 0 {
		fmt.Printf("      🔗 发现嵌套JS: %d 个\n", len(nestedJSFiles))
	}

	// 🎯 关键1：先从当前JS提取路由
	// 完全引用 Packer-InfoFinder _build_path_patterns() 原版正则
	patterns := []*regexp.Regexp{
		// 1. 完整URL（带协议或//开头）
		regexp.MustCompile(`(?:"|')((?:(?:https?|wss?|ftp):)?//[^\s"'<>]{6,})(?:"|')`),
		// 2. 相对路径（/、../、./开头）
		regexp.MustCompile(`(?:"|')((?:/|\.\./|\./)[^"'<>|*()\[\]\\]{2,})(?:"|')`),
		// 3. src/href/url/api/endpoint/baseUrl/data-src/data-href 等属性
		regexp.MustCompile(`(?i)(?:src|href|url|api|endpoint|baseUrl|baseURL|apiUrl|apiURL|requestUrl|serverUrl|action|formaction|data-(?:src|href|url))\s*[:=]\s*["']([^"']+)["']`),
		// 4. path/route/uri/pathname 字段
		regexp.MustCompile(`(?i)(?:path|route|uri|URI|pathname)\s*[:=]\s*["']([^"']+)["']`),
		// 5. fetch/request/useFetch/useSWR/useQuery/axios/http/api/service 调用
		regexp.MustCompile(`(?:fetch|request|useFetch|useSWR|useQuery|axios\.(?:get|post|put|delete|patch|request)|(?:\$?(?:http|axios|api|service))\.(?:get|post|put|delete|patch|request)|\.ajax)\s*\(\s*["']([^"']+)["']`),
		// 6. window.location.href/pathname 赋值
		regexp.MustCompile(`window\.location\.(?:href|pathname)\s*=\s*["']([^"']+)["']`),
		// 7. 带扩展名的相对端点（如 user/list.action）
		regexp.MustCompile(`(?:"|')([a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/]{1,}\.(?:[a-zA-Z]{1,4}|action)(?:[\?#][^"']{0,})?)(?:"|')`),
		// 8. 通用相对路径（含/的字符串）
		regexp.MustCompile(`(?:"|')([a-zA-Z0-9_\-/.]{1,}/[a-zA-Z0-9_\-/.]{3,}(?:[\?#][^"']{0,})?)(?:"|')`),
		// 9. 变量名含 url/api/path/endpoint/uri 的赋值
		regexp.MustCompile(`(?i)\b\w+(?:_?url|_?api|_?path|_?endpoint|_?uri)\s*[:=]\s*["']([^"']+)["']`),
		// 10. HTTP 方法 + 路径字符串（如 "GET /api/user"）
		regexp.MustCompile(`(?:"|')(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+((?:/|https?://)[^\s"']+)(?:"|')`),
		// 11. 变量拼接路径（如 baseUrl + "/api/user"）
		regexp.MustCompile(`(?i)\b\w*(?:url|api|path|endpoint|uri|base|host|server|prefix|root)\w*\s*\+\s*["']([a-zA-Z0-9_\-/.]+)["']`),
		// 12. 宽松相对路径（/、../、./开头，允许更多字符）
		regexp.MustCompile(`(?:"|')((?:/|\.\./|\./)[^"'|*\\]{2,})(?:"|')`),
		// 13. JSON转义：\"src/href/url/...\":\"value\"
		regexp.MustCompile(`(?i)\\"(?:src|href|url|api|endpoint|baseUrl|baseURL|apiUrl|apiURL|requestUrl|serverUrl)\\"\\s*[=:]\\s*\\"([^"\\]+)\\"`),
		// 14. JSON转义：\"path/route/uri\":\"value\"
		regexp.MustCompile(`(?i)\\"(?:path|route|uri|URI|pathname)\\"\\s*[=:]\\s*\\"([^"\\]+)\\"`),
		// 15. JSON转义完整URL
		regexp.MustCompile(`\\"((?:https?:)?//[^"\\\\\\s<>]{6,})\\"`),
		// 16. JSON转义相对路径
		regexp.MustCompile(`\\"((?:/|\.\./|\./)[^"\\<>|*()\[\]]{2,})\\"`),
	}

	seen := make(map[string]bool)
	for _, pattern := range patterns {
		matches := pattern.FindAllStringSubmatch(jsContent, -1)
		for _, match := range matches {
			if len(match) > 1 {
				path := match[1]

				// 过滤规则
				if re.isValidRoute(path) && !seen[path] {
					routes = append(routes, path)
					seen[path] = true
				}
			}
		}
	}

	if len(routes) > 0 {
		// 安全截取 URL 后30个字符
		displayURL := jsURL
		if len(jsURL) > 30 {
			displayURL = "..." + jsURL[len(jsURL)-30:]
		}
		fmt.Printf("      📄 %s: 提取 %d 条路由\n", displayURL, len(routes))
	} else {
		// 🔥 调试：如果没有提取到路由，输出JS内容预览
		displayURL := jsURL
		if len(jsURL) > 30 {
			displayURL = "..." + jsURL[len(jsURL)-30:]
		}
		previewLen := 500
		if len(jsContent) < previewLen {
			previewLen = len(jsContent)
		}
		fmt.Printf("      ⚠️ %s: 未提取到路由，JS内容预览（前%d字符）:\n%s\n", displayURL, previewLen, jsContent[:previewLen])
	}

	// 🔥 Packer-InfoFinder 对齐：从 SourceMap 恢复出的源码里继续抽路由。
	// 很多 Vue/React/TS 项目的 router 配置不以可读形态留在压缩 bundle 中，而在 .map 的 sourcesContent 里。
	sourceMapRoutes := re.extractRoutesFromSourceMaps(ctx, jsURL, jsContent)
	if len(sourceMapRoutes) > 0 {
		fmt.Printf("      🗺️ SourceMap 提取 %d 条路由\n", len(sourceMapRoutes))
		routes = append(routes, sourceMapRoutes...)
	}

	// 🔥🔥🔥 关键2：立即递归分析嵌套的JS文件（带深度控制和循环检测）
	for _, nestedJS := range nestedJSFiles {
		// 🔥 循环检测：在递归前检查是否已分析过，防止 A->B->A 的死循环
		re.mu.Lock()
		alreadyAnalyzed := re.analyzedJSFiles[nestedJS]
		re.mu.Unlock()

		if alreadyAnalyzed {
			continue // 跳过已分析的JS，防止循环
		}

		// 🔥 递归分析，深度+1
		nestedRoutes := re.analyzeJSFileWithDepth(ctx, nestedJS, depth+1)
		routes = append(routes, nestedRoutes...)
	}

	return routes
}

// GetJSFileSize 获取JS文件的大小
func (re *RouteExtractor) GetJSFileSize(jsURL string) int64 {
	re.mu.Lock()
	defer re.mu.Unlock()
	return re.jsFileSizes[jsURL]
}

func (re *RouteExtractor) extractRoutesFromSourceMaps(ctx context.Context, jsURL string, jsContent string) []string {
	sourceMapURLs := re.discoverSourceMapURLs(jsURL, jsContent)
	if len(sourceMapURLs) == 0 {
		return nil
	}

	seen := make(map[string]bool)
	var routes []string
	for _, mapURL := range sourceMapURLs {
		if ctx.Err() != nil {
			return routes
		}
		payload, err := re.loadSourceMapPayload(ctx, mapURL)
		if err != nil {
			if isFileLeakContextError(err) || ctx.Err() != nil {
				fmt.Printf("      ⚠️ SourceMap读取跳过: %s - 上下文已取消/超时\n", mapURL)
				return routes
			}
			fmt.Printf("      ⚠️ SourceMap读取失败: %s - %v\n", mapURL, err)
			continue
		}
		extracted := re.extractRoutesFromSourceMapPayload(payload)
		for _, route := range extracted {
			if !seen[route] {
				seen[route] = true
				routes = append(routes, route)
			}
		}
	}
	return routes
}

func isFileLeakContextError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "context canceled") ||
		strings.Contains(msg, "context deadline exceeded") ||
		strings.Contains(msg, "deadline exceeded")
}

func (re *RouteExtractor) discoverSourceMapURLs(jsURL string, jsContent string) []string {
	seen := make(map[string]bool)
	var candidates []string
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		raw = strings.Trim(raw, `"'`)
		if raw == "" {
			return
		}
		if !strings.HasPrefix(raw, "data:") {
			if parsedBase, err := url.Parse(jsURL); err == nil {
				if parsedRaw, err := url.Parse(raw); err == nil {
					raw = parsedBase.ResolveReference(parsedRaw).String()
				}
			}
		}
		if !seen[raw] {
			seen[raw] = true
			candidates = append(candidates, raw)
		}
	}

	sourceMapPattern := regexp.MustCompile(`(?m)(?:^|[\r\n])\s*//#\s*sourceMappingURL=([^\s]+)`)
	for _, match := range sourceMapPattern.FindAllStringSubmatch(jsContent, -1) {
		if len(match) > 1 {
			add(match[1])
		}
	}

	if !strings.HasSuffix(strings.ToLower(strings.Split(jsURL, "?")[0]), ".map") {
		add(strings.Split(jsURL, "#")[0] + ".map")
	}
	return candidates
}

func (re *RouteExtractor) loadSourceMapPayload(ctx context.Context, mapURL string) (*sourceMapPayload, error) {
	var data []byte
	if strings.HasPrefix(mapURL, "data:") {
		idx := strings.Index(mapURL, ",")
		if idx < 0 {
			return nil, fmt.Errorf("invalid data sourcemap")
		}
		meta := mapURL[:idx]
		raw := mapURL[idx+1:]
		if strings.Contains(meta, ";base64") {
			decoded, err := base64.StdEncoding.DecodeString(raw)
			if err != nil {
				return nil, err
			}
			data = decoded
		} else {
			decoded, err := url.QueryUnescape(raw)
			if err != nil {
				return nil, err
			}
			data = []byte(decoded)
		}
	} else {
		req, err := http.NewRequestWithContext(ctx, "GET", mapURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
		req.Header.Set("Accept", "application/json,*/*")
		resp, err := re.httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("status %d", resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 30*1024*1024))
		if err != nil {
			return nil, err
		}
		text, decompErr := decompressContent(body, resp.Header.Get("Content-Encoding"), mapURL)
		if decompErr == nil {
			data = []byte(text)
		} else {
			data = body
		}
	}

	var payload sourceMapPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, err
	}
	return &payload, nil
}

func (re *RouteExtractor) extractRoutesFromSourceMapPayload(payload *sourceMapPayload) []string {
	if payload == nil || len(payload.SourcesContent) == 0 {
		return nil
	}

	seen := make(map[string]bool)
	var routes []string
	for idx, content := range payload.SourcesContent {
		if strings.TrimSpace(content) == "" {
			continue
		}
		sourceName := ""
		if idx < len(payload.Sources) {
			sourceName = payload.Sources[idx]
		}
		if !looksLikeRouterSource(sourceName, content) && !sourceMapContentLooksRouteRich(content) {
			continue
		}
		for _, route := range extractRouteCandidatesFromContent(content) {
			if re.isValidRoute(route) && !seen[route] {
				seen[route] = true
				routes = append(routes, route)
			}
		}
	}
	return routes
}

// verifyJSURL 验证JS URL是否可访问（HTTP 200）
// Packer 对齐：先 HEAD 快探，HEAD 不支持/超时再 GET fallback，避免慢 CDN 或禁 HEAD 资源被误判不存在。
func (re *RouteExtractor) verifyJSURL(ctx context.Context, jsURL string) bool {
	verifyCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	doReq := func(method string) (int, error) {
		req, err := http.NewRequestWithContext(verifyCtx, method, jsURL, nil)
		if err != nil {
			return 0, err
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
		req.Header.Set("Accept", "*/*")

		resp, err := re.httpClient.Do(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		if method == "GET" {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		}
		return resp.StatusCode, nil
	}

	status, err := doReq("HEAD")
	if err == nil && status == http.StatusOK {
		return true
	}
	if err == nil && status != http.StatusMethodNotAllowed && status != http.StatusForbidden && status != http.StatusNotFound && status != 0 {
		return false
	}
	status, err = doReq("GET")
	return err == nil && status == http.StatusOK
}

// fuzzJSPath 智能FUZZ找到JS文件的真实路径
// 返回验证成功的完整URL，失败返回空字符串
func (re *RouteExtractor) fuzzJSPath(ctx context.Context, fileName string, baseURL *url.URL) string {
	// 🔥 从当前JS URL提取目录路径
	currentDir := ""
	if idx := strings.LastIndex(baseURL.Path, "/"); idx >= 0 {
		currentDir = baseURL.Path[:idx+1]
	}

	// 🔥 构建候选路径列表（按优先级排序）
	candidatePaths := []string{
		// 1. 首先尝试当前JS所在目录（最可能）
		currentDir + fileName,
	}

	// 2. 如果当前目录不是根目录，尝试常见的JS目录
	if currentDir != "/" && currentDir != "" {
		// 提取可能的基础路径
		parts := strings.Split(strings.Trim(currentDir, "/"), "/")
		if len(parts) > 0 {
			// 尝试保留第一级目录
			candidatePaths = append(candidatePaths, "/"+parts[0]+"/"+fileName)
		}
	}

	// 3. 常见的JS目录（作为后备）
	commonDirs := []string{"/js/", "/static/js/", "/assets/", "/dist/", "/build/"}
	for _, dir := range commonDirs {
		if dir != currentDir {
			candidatePaths = append(candidatePaths, dir+fileName)
		}
	}

	// 🔥 并发验证候选路径（最多同时3个）
	type result struct {
		url     string
		success bool
	}
	resultChan := make(chan result, len(candidatePaths))

	// 限制并发数
	sem := make(chan struct{}, 3)
	var wg sync.WaitGroup

	for _, path := range candidatePaths {
		wg.Add(1)
		go func(p string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			fullURL := fmt.Sprintf("%s://%s%s", baseURL.Scheme, baseURL.Host, p)
			if re.verifyJSURL(ctx, fullURL) {
				resultChan <- result{url: fullURL, success: true}
			}
		}(path)
	}

	// 等待所有验证完成
	go func() {
		wg.Wait()
		close(resultChan)
	}()

	// 返回第一个成功的URL
	for r := range resultChan {
		if r.success {
			return r.url
		}
	}

	return ""
}

// extractNestedJSFiles 从JS内容中提取嵌套的JS文件引用
// 🔥 智能版：对于纯文件名，使用已验证的JS目录进行HTTP验证，找到真实路径
func (re *RouteExtractor) extractNestedJSFiles(jsContent, currentJSURL string) []string {
	jsFiles := make([]string, 0)
	seen := make(map[string]bool)

	// 🔥 获取全局JS池和已分析列表的快照
	re.mu.Lock()
	analyzedCopy := make(map[string]bool)
	for k, v := range re.analyzedJSFiles {
		analyzedCopy[k] = v
	}
	discoveredCopy := make(map[string]bool)
	for k, v := range re.discoveredJS {
		discoveredCopy[k] = v
	}
	// 🔥 获取已验证的JS目录列表（用于后续FUZZ）
	verifiedDirs := make([]string, 0, len(re.verifiedJSDirs))
	for dir := range re.verifiedJSDirs {
		verifiedDirs = append(verifiedDirs, dir)
	}
	re.mu.Unlock()

	// 解析当前JS的URL作为base
	baseURL, err := url.Parse(currentJSURL)
	if err != nil {
		return jsFiles
	}

	// 🔥 从当前JS URL提取目录路径（完整URL格式）
	currentJSDir := ""
	if idx := strings.LastIndex(baseURL.Path, "/"); idx >= 0 {
		currentJSDir = baseURL.Scheme + "://" + baseURL.Host + baseURL.Path[:idx+1]
	}

	// 🎯 提取完整路径的JS引用（直接使用，不需要FUZZ）
	fullPathPatterns := []*regexp.Regexp{
		// 绝对路径
		regexp.MustCompile(`["'](/[a-zA-Z0-9\-_/]+\.js)["']`),
		// 协议相对URL
		regexp.MustCompile(`["'](//[^"']+\.js)["']`),
		// 完整URL
		regexp.MustCompile(`["'](https?://[^"']+\.js)["']`),
		// 相对路径
		regexp.MustCompile(`["'](\.\.?/[a-zA-Z0-9\-_/.]+\.js)["']`),
		// ES6 动态 import
		regexp.MustCompile(`import\s*\(\s*["']([^"']+\.js)["']\s*\)`),
		// CommonJS require
		regexp.MustCompile(`require\s*\(\s*["']([^"']+\.js)["']\s*\)`),
		// Vite 特定格式
		regexp.MustCompile(`__vitePreload\s*\(\s*\(\)\s*=>\s*import\s*\(\s*["']([^"']+\.js)["']\s*\)`),
		regexp.MustCompile(`\(\)\s*=>\s*import\s*\(\s*["']([^"']+\.js)["']\s*\)`),
	}

	for _, pattern := range fullPathPatterns {
		matches := pattern.FindAllStringSubmatch(jsContent, -1)
		for _, match := range matches {
			if len(match) > 1 {
				jsPath := strings.TrimSpace(match[1])

				// 跳过变量插值（如 ${name}.js）
				if strings.Contains(jsPath, "${") || strings.Contains(jsPath, "$") {
					continue
				}

				// 跳过纯数字（webpack chunk ID）
				if matched, _ := regexp.MatchString(`^\d+$`, jsPath); matched {
					continue
				}

				// 如果不是以 / 或 . 开头，尝试补全路径
				if !strings.HasPrefix(jsPath, "/") && !strings.HasPrefix(jsPath, ".") && !strings.HasPrefix(jsPath, "http") {
					// 可能是相对于当前 JS 目录的路径
					jsPath = "./" + jsPath
				}

				// 🔥 智能处理不同类型的URL
				var fullURL string
				if strings.HasPrefix(jsPath, "//") {
					// 协议相对URL
					fullURL = baseURL.Scheme + ":" + jsPath
				} else if strings.HasPrefix(jsPath, "http://") || strings.HasPrefix(jsPath, "https://") {
					// 完整URL
					fullURL = jsPath
				} else {
					// 相对路径，解析为绝对URL
					if absURL, err := url.Parse(jsPath); err == nil {
						resolved := baseURL.ResolveReference(absURL)
						fullURL = resolved.String()
					}
				}

				if fullURL == "" {
					continue
				}

				// 🔥 必须是JS文件，且未见过，且不在全局JS池中，且未被分析过（防止死循环）
				if strings.HasSuffix(strings.ToLower(fullURL), ".js") &&
					!seen[fullURL] &&
					!discoveredCopy[fullURL] &&
					!analyzedCopy[fullURL] {
					// 🔥 解析URL获取host
					parsedURL, err := url.Parse(fullURL)
					if err != nil {
						continue
					}
					// Packer 对齐：允许同主域/可信 CDN chunk。现代站点常把业务 chunk 放在 static/CDN 子域。
					if re.isSameSiteJSHost(parsedURL.Host, baseURL.Host) || parsedURL.Host == "" {
						jsFiles = append(jsFiles, fullURL)
						seen[fullURL] = true
						// 🔥 立即加入全局JS池，防止其他goroutine重复发现
						re.mu.Lock()
						re.discoveredJS[fullURL] = true
						re.mu.Unlock()
						fmt.Printf("        ↳ 嵌套: %s\n", jsPath)
					}
				}
			}
		}
	}

	// 🔥🔥🔥 关键改进：提取纯文件名的chunk，使用HTTP验证找到真实路径 🔥🔥🔥
	chunkFilePatterns := []*regexp.Regexp{
		// webpack chunk 文件名: "chunk-abc123.js", "vendors~main.abc.js"
		regexp.MustCompile(`["'](chunk-[a-zA-Z0-9\-_]+\.js)["']`),
		regexp.MustCompile(`["']([a-zA-Z0-9~\-_]+\.[a-f0-9]{6,}\.js)["']`),
		regexp.MustCompile(`["']([a-zA-Z0-9\-_]+\.chunk\.js)["']`),
		regexp.MustCompile(`["'](vendors[~\-][a-zA-Z0-9\-_~]+\.js)["']`),
		regexp.MustCompile(`["'](runtime[~\-][a-zA-Z0-9\-_]+\.js)["']`),
		// vite chunk: "index-abc123.js", "About-def456.js"
		regexp.MustCompile(`["']([A-Z][a-zA-Z0-9\-_]*-[a-f0-9]+\.js)["']`),
		regexp.MustCompile(`["']([a-z][a-zA-Z0-9\-_]*-[a-f0-9]+\.js)["']`),
		// 纯hash文件名: "abc12345.js"
		regexp.MustCompile(`["']([a-f0-9]{8,}\.js)["']`),
	}

	// 🔥 收集所有需要FUZZ的纯文件名
	chunkFileNames := make(map[string]bool)
	for _, pattern := range chunkFilePatterns {
		matches := pattern.FindAllStringSubmatch(jsContent, -1)
		for _, match := range matches {
			if len(match) > 1 {
				chunkFileName := match[1]
				// 跳过当前文件自己
				if strings.HasSuffix(baseURL.Path, chunkFileName) {
					continue
				}
				// 跳过已经是完整路径的
				if strings.Contains(chunkFileName, "/") {
					continue
				}
				chunkFileNames[chunkFileName] = true
			}
		}
	}

	// 🔥 提取 webpack chunk 映射中的 hash 值
	// 格式: {123:"abc123",456:"def456"}
	chunkHashPattern := regexp.MustCompile(`\d+\s*:\s*["']([a-zA-Z0-9\-_]+)["']`)
	chunkHashes := chunkHashPattern.FindAllStringSubmatch(jsContent, -1)
	for _, h := range chunkHashes {
		if len(h) > 1 {
			hashValue := h[1]
			// 跳过纯数字和太短的
			if len(hashValue) < 6 {
				continue
			}
			if matched, _ := regexp.MatchString(`^\d+$`, hashValue); matched {
				continue
			}
			// 添加可能的文件名格式
			chunkFileNames[hashValue+".js"] = true
		}
	}

	// Packer-InfoFinder 对齐：恢复 webpack runtime 中的 chunk 文件生成函数。
	// 典型形态：u.u=function(e){return "js/"+({123:"admin"}[e]||e)+"."+{123:"abcdef"}[e]+".js"}
	for _, chunkName := range re.extractWebpackRuntimeChunkCandidates(jsContent, baseURL) {
		if chunkName == "" || strings.Contains(chunkName, "${") {
			continue
		}
		if strings.HasPrefix(chunkName, "http://") || strings.HasPrefix(chunkName, "https://") {
			if !seen[chunkName] && !discoveredCopy[chunkName] && !analyzedCopy[chunkName] {
				jsFiles = append(jsFiles, chunkName)
				seen[chunkName] = true
				re.mu.Lock()
				re.discoveredJS[chunkName] = true
				re.mu.Unlock()
			}
			continue
		}
		chunkFileNames[chunkName] = true
	}

	// 🔥🔥🔥 核心：对每个纯文件名进行HTTP验证，找到真实路径 🔥🔥🔥
	ctx := context.Background()
	for chunkFileName := range chunkFileNames {
		// 🔥 构建候选URL列表（按优先级排序）
		candidateURLs := make([]string, 0)

		// 1. 首先尝试当前JS所在目录（最可能正确）
		if currentJSDir != "" {
			candidateURLs = append(candidateURLs, currentJSDir+chunkFileName)
		}

		// 2. 然后尝试所有已验证存在的JS目录
		for _, verifiedDir := range verifiedDirs {
			candidateURL := verifiedDir + chunkFileName
			// 避免重复
			if candidateURL != currentJSDir+chunkFileName {
				candidateURLs = append(candidateURLs, candidateURL)
			}
		}

		// 🔥 依次验证每个候选URL，找到第一个有效的就停止
		var verifiedURL string
		for _, candidateURL := range candidateURLs {
			// 跳过已经发现或分析过的
			if seen[candidateURL] || discoveredCopy[candidateURL] || analyzedCopy[candidateURL] {
				continue
			}

			// 🔥🔥🔥 关键：发送HTTP HEAD请求验证URL是否存在 🔥🔥🔥
			if re.verifyJSURL(ctx, candidateURL) {
				verifiedURL = candidateURL
				fmt.Printf("        ✅ chunk验证成功: %s\n", candidateURL)
				break // 找到有效URL，停止尝试
			}
		}

		// 🔥 只有验证成功的URL才加入队列
		if verifiedURL != "" && !seen[verifiedURL] {
			jsFiles = append(jsFiles, verifiedURL)
			seen[verifiedURL] = true
			re.mu.Lock()
			re.discoveredJS[verifiedURL] = true
			re.mu.Unlock()
		}
	}

	return jsFiles
}

// extractPublicPath 从JS内容中提取 webpack/vite 的 publicPath
func (re *RouteExtractor) extractPublicPath(jsContent string, baseURL *url.URL) string {
	// 尝试多种 publicPath 模式
	patterns := []*regexp.Regexp{
		// webpack: __webpack_public_path__ = "/static/"
		regexp.MustCompile(`__webpack_public_path__\s*=\s*["']([^"']+)["']`),
		// webpack: publicPath: "/static/"
		regexp.MustCompile(`publicPath\s*:\s*["']([^"']+)["']`),
		// vite: base: "/app/"
		regexp.MustCompile(`base\s*:\s*["']([^"']+)["']`),
		// webpack 5: o.p = "/static/"
		regexp.MustCompile(`[a-z]\.p\s*=\s*["']([^"']+)["']`),
		// webpack 5 压缩: e.p="/static/"
		regexp.MustCompile(`[a-z]\.p=["']([^"']+)["']`),
	}

	for _, pattern := range patterns {
		matches := pattern.FindStringSubmatch(jsContent)
		if len(matches) > 1 {
			publicPath := matches[1]
			// 验证是否是有效路径
			if strings.HasPrefix(publicPath, "/") || strings.HasPrefix(publicPath, "http") {
				return publicPath
			}
		}
	}

	// 🔥 从当前 JS URL 推断 publicPath
	jsPath := baseURL.Path
	if idx := strings.LastIndex(jsPath, "/"); idx > 0 {
		return jsPath[:idx+1]
	}

	return ""
}

func (re *RouteExtractor) extractWebpackRuntimeChunkCandidates(jsContent string, baseURL *url.URL) []string {
	type mapBlock struct {
		start  int
		values map[string]string
	}
	findMaps := func(content string) []mapBlock {
		entryRE := regexp.MustCompile(`(?:"?)(\d+)(?:"?)\s*:\s*["']([^"']+)["']`)
		var maps []mapBlock
		maxScan := len(content)
		if maxScan > 1024*1024 {
			maxScan = 1024 * 1024
		}
		for i := 0; i < maxScan; i++ {
			if content[i] != '{' {
				continue
			}
			depth := 1
			j := i + 1
			for j < len(content) && depth > 0 && j-i < 120000 {
				switch content[j] {
				case '{':
					depth++
				case '}':
					depth--
				}
				j++
			}
			if depth != 0 {
				continue
			}
			block := content[i:j]
			if strings.Contains(block, "return") || strings.Contains(block, "function") {
				continue
			}
			matches := entryRE.FindAllStringSubmatch(block, -1)
			if len(matches) < 2 {
				continue
			}
			values := make(map[string]string)
			for _, match := range matches {
				if len(match) >= 3 {
					values[match[1]] = match[2]
				}
			}
			if len(values) >= 2 {
				maps = append(maps, mapBlock{start: i, values: values})
			}
			i = j - 1
		}
		return maps
	}

	maps := findMaps(jsContent)
	if len(maps) == 0 {
		return nil
	}
	publicPath := re.extractExplicitPublicPath(jsContent, baseURL)
	var pathPrefix string
	prefixRE := regexp.MustCompile(`return\s+["']([^"']*/)?["']\s*\+`)
	if m := prefixRE.FindStringSubmatch(jsContent); len(m) > 1 {
		pathPrefix = m[1]
	}

	seen := make(map[string]bool)
	var candidates []string
	for i := 0; i < len(maps); i++ {
		for j := i + 1; j < len(maps); j++ {
			left, right := maps[i], maps[j]
			if left.start > right.start {
				left, right = right, left
			}
			if right.start-left.start > 120000 {
				continue
			}
			for id, name := range left.values {
				hash, ok := right.values[id]
				if !ok || len(hash) < 6 {
					continue
				}
				filename := name
				if !strings.HasSuffix(strings.ToLower(filename), ".js") {
					if strings.Contains(filename, ".") {
						filename = filename + ".js"
					} else {
						filename = filename + "." + hash + ".js"
					}
				}
				if pathPrefix != "" && !strings.Contains(filename, "/") {
					filename = pathPrefix + filename
				}
				if publicPath != "" && !strings.HasPrefix(filename, "http") && strings.Contains(filename, "/") {
					filename = strings.TrimRight(publicPath, "/") + "/" + strings.TrimLeft(filename, "/")
				}
				if !seen[filename] {
					seen[filename] = true
					candidates = append(candidates, filename)
				}
			}
		}
	}
	return candidates
}

func (re *RouteExtractor) extractExplicitPublicPath(jsContent string, baseURL *url.URL) string {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`__webpack_public_path__\s*=\s*["']([^"']+)["']`),
		regexp.MustCompile(`publicPath\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`[a-z]\.p\s*=\s*["']([^"']+)["']`),
		regexp.MustCompile(`[a-z]\.p=["']([^"']+)["']`),
	}
	for _, pattern := range patterns {
		matches := pattern.FindStringSubmatch(jsContent)
		if len(matches) <= 1 {
			continue
		}
		publicPath := strings.TrimSpace(matches[1])
		if publicPath == "" {
			continue
		}
		if strings.HasPrefix(publicPath, "http://") || strings.HasPrefix(publicPath, "https://") {
			return publicPath
		}
		if strings.HasPrefix(publicPath, "/") && baseURL != nil {
			return fmt.Sprintf("%s://%s%s", baseURL.Scheme, baseURL.Host, publicPath)
		}
	}
	return ""
}

// looksLikeRouterSource 判断JS文件是否像路由定义文件（借鉴 Packer-InfoFinder _looks_like_router_source）
// 路由文件通常包含 createRouter/useRoutes/RouterModule 等关键词
func looksLikeRouterSource(jsURL, jsContent string) bool {
	urlLower := strings.ToLower(jsURL)
	// 文件名提示
	routerHints := []string{"router", "routes", "routing", "navigation", "nav"}
	for _, hint := range routerHints {
		if strings.Contains(urlLower, hint) {
			return true
		}
	}
	// 代码内容提示
	codeHints := []string{
		"createRouter", "createBrowserRouter", "createHashRouter",
		"useRoutes", "RouterModule", "Routes.forRoot", "Routes.forChild",
		"defineRoutes", "createRoute", "addRoute",
		"path:", `"path"`, `'path'`,
	}
	for _, hint := range codeHints {
		if strings.Contains(jsContent, hint) {
			return true
		}
	}
	return false
}

func sourceMapContentLooksRouteRich(content string) bool {
	hints := []string{
		"routes:", "path:", `"path"`, `'path'`,
		"createRouter", "createBrowserRouter", "useRoutes",
		"router.push", "axios.", "fetch(",
	}
	for _, hint := range hints {
		if strings.Contains(content, hint) {
			return true
		}
	}
	return false
}

func extractRouteCandidatesFromContent(content string) []string {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`(?i)(?:path|route|uri|pathname|redirect|redirectTo|to|from)\s*[:=]\s*["']([^"']+)["']`),
		regexp.MustCompile(`(?:fetch|request|axios\.(?:get|post|put|delete|patch|request)|\.ajax|\$\.get|\$\.post)\s*\(\s*["']([^"']+)["']`),
		regexp.MustCompile(`(?i)\b\w*(?:url|api|path|endpoint|uri)\w*\s*[:=]\s*["']([^"']+)["']`),
		regexp.MustCompile(`["']((?:/|\.\./|\./)[^"'<>|*()\[\]\\]{2,})["']`),
		regexp.MustCompile(`["']([a-zA-Z0-9_\-/.]{1,}/[a-zA-Z0-9_\-/.]{3,}(?:[\?#][^"']{0,})?)["']`),
		regexp.MustCompile(`["'](?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+((?:/|https?://)[^\s"']+)["']`),
	}
	seen := make(map[string]bool)
	var routes []string
	for _, pattern := range patterns {
		for _, match := range pattern.FindAllStringSubmatch(content, -1) {
			if len(match) < 2 {
				continue
			}
			candidate := normalizeRoutePath(match[1])
			if candidate == "" || seen[candidate] {
				continue
			}
			seen[candidate] = true
			routes = append(routes, candidate)
		}
	}
	return routes
}

func uniqueStrings(items []string) []string {
	seen := make(map[string]bool, len(items))
	result := make([]string, 0, len(items))
	for _, item := range items {
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		result = append(result, item)
	}
	return result
}

// normalizeRoutePath 标准化路径候选值（借鉴 Packer-InfoFinder _normalize_path_candidate）
func normalizeRoutePath(raw string) string {
	path := strings.TrimSpace(raw)
	if path == "" {
		return ""
	}
	// 去掉首尾引号/反引号
	path = strings.Trim(path, "\"'`")
	// JS 转义斜杠
	path = strings.ReplaceAll(path, "\\/", "/")
	// 去掉尾部拼接残片
	path = regexp.MustCompile(`[),;]+$`).ReplaceAllString(path, "")
	// 模板插值剥离：${xxx} → 空
	path = regexp.MustCompile(`\$\{[^}]*\}`).ReplaceAllString(path, "")
	// 合并连续斜杠
	path = regexp.MustCompile(`/{2,}`).ReplaceAllString(path, "/")
	// 路径参数标准化：{userId} → :userId，[id] → :id，<int:id> → :id
	path = regexp.MustCompile(`\{(\w+)\}`).ReplaceAllString(path, ":$1")
	path = regexp.MustCompile(`\[(\w+)\]`).ReplaceAllString(path, ":$1")
	path = regexp.MustCompile(`<(?:\w+:)?(\w+)>`).ReplaceAllString(path, ":$1")
	return strings.TrimSpace(path)
}

// pathNoisePatterns 完全引用 Packer-InfoFinder _path_noise_patterns
var pathNoisePatterns = []*regexp.Regexp{
	regexp.MustCompile(`^\+`),
	regexp.MustCompile(`^\$?\{`),
	regexp.MustCompile(`^#`),
	regexp.MustCompile(`^\?`),
	regexp.MustCompile(`^[A-Za-z]:\\`),
	regexp.MustCompile(`\s`),
	regexp.MustCompile(`^\d+(?:\.\d+)?$`),
	regexp.MustCompile(`^[DMYmdy]{1,4}/[DMYmdy]{1,4}/[DMYmdy]{1,4}$`),
	regexp.MustCompile(`/\./`),   // /./my.js 这种当前目录引用
	regexp.MustCompile(`/\.\./`), // /../ 路径穿越
	regexp.MustCompile(`^\d{1,4}/\d{1,2}/\d{1,4}$`),
	regexp.MustCompile(`^/\*`),
	regexp.MustCompile(`^/[a-zA-Z]$`),
	regexp.MustCompile(`^/:[^/]+`),
	regexp.MustCompile(`(?:\(\?:|\(\?!|\(\?=)`),
	regexp.MustCompile(`[<>|` + "`" + `\\\[\]()*]`),
	regexp.MustCompile(`(?i)\b(?:undefined|null)\b`),
	regexp.MustCompile(`(?i)_ngcontent`),
}

// pathNoiseStrings 完全引用 Packer-InfoFinder _path_noise_strings
var pathNoiseStrings = map[string]bool{
	"http://": true, "https://": true, "/#": true, "/?": true,
	"//": true, "/,": true, "/g,": true,
}

// isValidRoute 完全对齐 Packer-InfoFinder _is_acceptable_path
func (re *RouteExtractor) isValidRoute(path string) bool {
	if len(path) < 2 || len(path) > 300 {
		return false
	}

	if pathNoiseStrings[path] {
		return false
	}

	for _, p := range pathNoisePatterns {
		if p.MatchString(path) {
			return false
		}
	}

	lowerPath := strings.ToLower(path)

	// MIME 类型前缀
	for _, p := range []string{"application/", "text/", "image/", "audio/", "video/", "font/", "multipart/"} {
		if strings.HasPrefix(lowerPath, p) {
			return false
		}
	}

	// 时区路径（仅两段且第二段首字母大写，如 Asia/Shanghai）
	parts := []string{}
	for _, s := range strings.Split(path, "/") {
		if s != "" {
			parts = append(parts, s)
		}
	}
	tzPrefixes := map[string]bool{
		"africa": true, "america": true, "asia": true, "europe": true,
		"pacific": true, "atlantic": true, "indian": true, "antarctica": true, "arctic": true,
	}
	if len(parts) == 2 && tzPrefixes[strings.ToLower(parts[0])] && len(parts[1]) > 0 && parts[1][0] >= 'A' && parts[1][0] <= 'Z' {
		return false
	}

	// 模块导入路径（./、../），除非含接口关键词
	modulePrefixes := []string{"./", "../"}
	isModulePath := false
	for _, mp := range modulePrefixes {
		if strings.HasPrefix(path, mp) {
			isModulePath = true
			break
		}
	}
	if isModulePath {
		keepKeywords := []string{"api", "rest", "graphql", "auth", "oauth", "login", "logout", "token",
			"admin", "dashboard", "internal", "config", "upload", "download", "rpc",
			"openapi", "v1", "v2", "v3", "ws", "wss", "socket", "stream", "webhook",
			"callback", "notify", "push", "payment", "order", "user", "account", "member",
			"register", "signup"}
		hasKeyword := false
		for _, kw := range keepKeywords {
			if strings.Contains(lowerPath, kw) {
				hasKeyword = true
				break
			}
		}
		if !hasKeyword {
			return false
		}
	}

	// 完整URL：检查是否为第一方域名
	isFullURL := strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") || strings.HasPrefix(path, "//")
	if isFullURL {
		parseTarget := path
		if strings.HasPrefix(path, "//") {
			parseTarget = "https:" + path
		}
		parsedURL, err := url.Parse(parseTarget)
		if err != nil {
			return false
		}
		hostNoPort := strings.ToLower(strings.Split(parsedURL.Hostname(), ":")[0])
		if hostNoPort == "" {
			return false
		}
		route := strings.ToLower(parsedURL.Path)
		// 第一方域名检查
		if re.targetHost != "" {
			targetBase := re.targetHost
			if idx := strings.LastIndex(targetBase, ":"); idx > 0 {
				targetBase = targetBase[:idx]
			}
			rootParts := strings.Split(targetBase, ".")
			var rootBaseDomain string
			if len(rootParts) >= 2 {
				rootBaseDomain = rootParts[len(rootParts)-2] + "." + rootParts[len(rootParts)-1]
			} else {
				rootBaseDomain = targetBase
			}
			hostParts := strings.Split(hostNoPort, ".")
			var baseDomain string
			if len(hostParts) >= 2 {
				baseDomain = hostParts[len(hostParts)-2] + "." + hostParts[len(hostParts)-1]
			} else {
				baseDomain = hostNoPort
			}
			if hostNoPort != targetBase && !strings.HasSuffix(hostNoPort, "."+targetBase) && baseDomain != rootBaseDomain {
				return false
			}
		}
		// 静态资源后缀
		pure := strings.SplitN(route, "?", 2)[0]
		pure = strings.SplitN(pure, "#", 2)[0]
		for _, ext := range []string{".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
			".webp", ".map", ".woff", ".woff2", ".ttf", ".eot", ".mp3", ".mp4",
			".avi", ".mov", ".pdf", ".zip", ".rar", ".7z", ".tar", ".gz", ".vue", ".ts", ".tsx", ".jsx"} {
			if strings.HasSuffix(pure, ext) {
				return false
			}
		}
		if route == "" || route == "/" {
			return false
		}
		return true
	}

	// 非完整URL：必须含 /
	if !strings.HasPrefix(path, "/") && !strings.Contains(path, "/") {
		return false
	}

	// 静态资源后缀
	pure := strings.SplitN(lowerPath, "?", 2)[0]
	pure = strings.SplitN(pure, "#", 2)[0]
	for _, ext := range []string{".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
		".webp", ".map", ".woff", ".woff2", ".ttf", ".eot", ".mp3", ".mp4",
		".avi", ".mov", ".pdf", ".zip", ".rar", ".7z", ".tar", ".gz", ".vue", ".ts", ".tsx", ".jsx"} {
		if strings.HasSuffix(pure, ext) {
			return false
		}
	}

	// 裸相对路径额外门槛（非/开头且无接口关键词时，要求至少两段且每段有意义）
	if !strings.HasPrefix(path, "/") {
		hasKeyword := false
		for _, kw := range []string{"api", "rest", "graphql", "auth", "oauth", "login", "logout", "token",
			"admin", "dashboard", "upload", "download", "v1", "v2", "v3", "webhook"} {
			if strings.Contains(lowerPath, kw) {
				hasKeyword = true
				break
			}
		}
		if !hasKeyword {
			segs := parts
			if len(segs) < 2 {
				return false
			}
			if len(segs[0]) <= 1 && len(segs[1]) <= 2 {
				return false
			}
		}
	}

	// 排除构建工具噪声路径
	for _, exclude := range []string{"/node_modules/", "/webpack/", "/hot-update", "/__webpack", "/__vite", "/sockjs-node"} {
		if strings.Contains(path, exclude) {
			return false
		}
	}

	return true
}

// normalizeRoute 标准化路由,将相对路径和绝对路径拼接到目标站点
// 🔥 三种格式处理:
// 1. 完整URL(https://api.hellobike.com/api) → 保持不变
// 2. 绝对路径(/api/xxx) → 拼接为 https://目标host/api/xxx
// 3. 相对路径(areaManage/createArea) → 拼接为 https://目标host/areaManage/createArea
func (re *RouteExtractor) normalizeRoute(route string, baseURL *url.URL) string {
	// 1. 完整URL,保持不变
	if strings.HasPrefix(route, "http://") || strings.HasPrefix(route, "https://") {
		return route
	}

	// 2. 绝对路径,拼接到目标站点
	if strings.HasPrefix(route, "/") {
		return fmt.Sprintf("%s://%s%s", baseURL.Scheme, baseURL.Host, route)
	}

	// 3. 相对路径,拼接到目标站点根路径
	// 注意:相对路径不以/开头,需要手动添加/
	return fmt.Sprintf("%s://%s/%s", baseURL.Scheme, baseURL.Host, route)
}

func (re *RouteExtractor) isSameSiteJSHost(candidateHost string, baseHost string) bool {
	candidate := strings.ToLower(strings.Split(candidateHost, ":")[0])
	base := strings.ToLower(strings.Split(baseHost, ":")[0])
	if candidate == "" || base == "" {
		return false
	}
	if candidate == base || strings.HasSuffix(candidate, "."+base) || strings.HasSuffix(base, "."+candidate) {
		return true
	}
	return extractBaseDomain(candidate) != "" && extractBaseDomain(candidate) == extractBaseDomain(base)
}

// extractNuxtRoutes 提取 Nuxt.js 路由
func (re *RouteExtractor) extractNuxtRoutes(ctx context.Context, baseURL *url.URL) []string {
	routes := make([]string, 0)

	// Nuxt.js 通常会有 payload.json
	payloadURL := fmt.Sprintf("%s://%s/payload.json", baseURL.Scheme, baseURL.Host)

	req, err := http.NewRequestWithContext(ctx, "GET", payloadURL, nil)
	if err != nil {
		return routes
	}

	resp, err := re.httpClient.Do(req)
	if err != nil {
		return routes
	}
	defer resp.Body.Close()

	if resp.StatusCode == 200 {
		body, _ := io.ReadAll(resp.Body)

		// 从 payload 中提取路由
		pathPattern := regexp.MustCompile(`["'](/[a-zA-Z0-9\-_/]+)["']`)
		matches := pathPattern.FindAllStringSubmatch(string(body), -1)

		seen := make(map[string]bool)
		for _, match := range matches {
			if len(match) > 1 && re.isValidRoute(match[1]) && !seen[match[1]] {
				routes = append(routes, match[1])
				seen[match[1]] = true
			}
		}

		fmt.Printf("      📦 payload.json: 提取 %d 条路由\n", len(routes))
	}

	return routes
}

// extractNextRoutes 提取 Next.js 路由
func (re *RouteExtractor) extractNextRoutes(ctx context.Context, baseURL *url.URL) []string {
	routes := make([]string, 0)

	// Next.js 通常会有 _buildManifest.js
	manifestURL := fmt.Sprintf("%s://%s/_next/static/chunks/pages/_buildManifest.js", baseURL.Scheme, baseURL.Host)

	req, err := http.NewRequestWithContext(ctx, "GET", manifestURL, nil)
	if err != nil {
		return routes
	}

	resp, err := re.httpClient.Do(req)
	if err != nil {
		return routes
	}
	defer resp.Body.Close()

	if resp.StatusCode == 200 {
		body, _ := io.ReadAll(resp.Body)

		// Next.js 路由格式
		pathPattern := regexp.MustCompile(`"(/[a-zA-Z0-9\-_/]*)":\[`)
		matches := pathPattern.FindAllStringSubmatch(string(body), -1)

		seen := make(map[string]bool)
		for _, match := range matches {
			if len(match) > 1 && !seen[match[1]] {
				routes = append(routes, match[1])
				seen[match[1]] = true
			}
		}

		fmt.Printf("      📦 buildManifest: 提取 %d 条路由\n", len(routes))
	}

	return routes
}

// extractRoutesFromHTML 直接从 HTML 提取路由配置
func (re *RouteExtractor) extractRoutesFromHTML(htmlContent string) []string {
	routes := make([]string, 0)
	seen := make(map[string]bool)

	// 🔥 增强版：查找内联的路由配置
	patterns := []*regexp.Regexp{
		// Vue Router 配置
		regexp.MustCompile(`routes:\s*\[([^\]]+)\]`),
		// window.__INITIAL_STATE__
		regexp.MustCompile(`__INITIAL_STATE__\s*=\s*(\{[^}]+\})`),
		// window.__NUXT__
		regexp.MustCompile(`__NUXT__\s*=\s*(\{[^}]+\})`),
		// Vue 3 / Vite
		regexp.MustCompile(`__VUE_PROD_DEVTOOLS__`),
		// Vue Router 4
		regexp.MustCompile(`createRouter\s*\(\s*\{[^}]*routes:\s*\[([^\]]+)\]`),
		// Vuex Store
		regexp.MustCompile(`__VUEX_STATE__\s*=\s*(\{[^}]+\})`),
		// Pinia Store
		regexp.MustCompile(`__PINIA_STATE__\s*=\s*(\{[^}]+\})`),
	}

	for _, pattern := range patterns {
		matches := pattern.FindAllStringSubmatch(htmlContent, -1)
		for _, match := range matches {
			if len(match) > 1 {
				// 从配置中提取路径
				pathPattern := regexp.MustCompile(`["'](/[a-zA-Z0-9\-_/:]+)["']`)
				paths := pathPattern.FindAllStringSubmatch(match[1], -1)

				for _, p := range paths {
					if len(p) > 1 && re.isValidRoute(p[1]) && !seen[p[1]] {
						routes = append(routes, p[1])
						seen[p[1]] = true
					}
				}
			}
		}
	}

	// 🔥 超级增强版：从 HTML 中提取所有可能的路径属性
	directPathPatterns := []*regexp.Regexp{
		// ========== 标准 HTML 属性 ==========
		regexp.MustCompile(`href=["']([^"']+)["']`),
		regexp.MustCompile(`src=["']([^"']+)["']`),
		regexp.MustCompile(`action=["']([^"']+)["']`),
		regexp.MustCompile(`poster=["']([^"']+)["']`),                 // video poster
		regexp.MustCompile(`background=["']([^"']+)["']`),             // 背景图
		regexp.MustCompile(`cite=["']([^"']+)["']`),                   // blockquote cite
		regexp.MustCompile(`data=["']([^"']+)["']`),                   // object data
		regexp.MustCompile(`formaction=["']([^"']+)["']`),             // form action
		regexp.MustCompile(`icon=["']([^"']+)["']`),                   // 图标
		regexp.MustCompile(`manifest=["']([^"']+)["']`),               // manifest
		regexp.MustCompile(`content=["']([^"']*url=([^"'\s;]+))["']`), // meta refresh

		// ========== data-* 属性（常用于 AJAX/动态加载）==========
		regexp.MustCompile(`data-url=["']([^"']+)["']`),
		regexp.MustCompile(`data-src=["']([^"']+)["']`), // 懒加载图片
		regexp.MustCompile(`data-href=["']([^"']+)["']`),
		regexp.MustCompile(`data-link=["']([^"']+)["']`),
		regexp.MustCompile(`data-api=["']([^"']+)["']`),
		regexp.MustCompile(`data-action=["']([^"']+)["']`),
		regexp.MustCompile(`data-path=["']([^"']+)["']`),
		regexp.MustCompile(`data-route=["']([^"']+)["']`),
		regexp.MustCompile(`data-endpoint=["']([^"']+)["']`),
		regexp.MustCompile(`data-target=["']([^"']+)["']`),
		regexp.MustCompile(`data-load=["']([^"']+)["']`),
		regexp.MustCompile(`data-ajax=["']([^"']+)["']`),
		regexp.MustCompile(`data-remote=["']([^"']+)["']`),
		regexp.MustCompile(`data-fetch=["']([^"']+)["']`),
		regexp.MustCompile(`data-request=["']([^"']+)["']`),
		regexp.MustCompile(`data-submit=["']([^"']+)["']`),
		regexp.MustCompile(`data-upload=["']([^"']+)["']`),
		regexp.MustCompile(`data-download=["']([^"']+)["']`),
		regexp.MustCompile(`data-image=["']([^"']+)["']`),
		regexp.MustCompile(`data-video=["']([^"']+)["']`),
		regexp.MustCompile(`data-audio=["']([^"']+)["']`),
		regexp.MustCompile(`data-file=["']([^"']+)["']`),
		regexp.MustCompile(`data-background=["']([^"']+)["']`),
		regexp.MustCompile(`data-poster=["']([^"']+)["']`),
		regexp.MustCompile(`data-original=["']([^"']+)["']`), // 懒加载原图
		regexp.MustCompile(`data-lazy=["']([^"']+)["']`),
		regexp.MustCompile(`data-preload=["']([^"']+)["']`),

		// ========== srcset 属性（响应式图片）==========
		regexp.MustCompile(`srcset=["']([^"']+)["']`),

		// ========== Vue/React/Angular 特殊属性 ==========
		regexp.MustCompile(`:href=["']([^"']+)["']`), // Vue 动态绑定
		regexp.MustCompile(`:src=["']([^"']+)["']`),
		regexp.MustCompile(`:action=["']([^"']+)["']`),
		regexp.MustCompile(`v-bind:href=["']([^"']+)["']`),
		regexp.MustCompile(`v-bind:src=["']([^"']+)["']`),
		regexp.MustCompile(`\[href\]=["']([^"']+)["']`), // Angular 属性绑定
		regexp.MustCompile(`\[src\]=["']([^"']+)["']`),
		regexp.MustCompile(`\[routerLink\]=["']([^"']+)["']`), // Angular 路由
		regexp.MustCompile(`ng-href=["']([^"']+)["']`),        // AngularJS
		regexp.MustCompile(`ng-src=["']([^"']+)["']`),
		regexp.MustCompile(`ng-include=["']([^"']+)["']`),

		// ========== 内联样式中的 URL ==========
		regexp.MustCompile(`url\s*\(\s*["']?([^"')]+)["']?\s*\)`),

		// ========== JavaScript 中的路径 ==========
		regexp.MustCompile(`window\.location\s*=\s*["']([^"']+)["']`),
		regexp.MustCompile(`window\.location\.href\s*=\s*["']([^"']+)["']`),
		regexp.MustCompile(`location\.href\s*=\s*["']([^"']+)["']`),
		regexp.MustCompile(`location\.replace\s*\(\s*["']([^"']+)["']`),
		regexp.MustCompile(`location\.assign\s*\(\s*["']([^"']+)["']`),
		regexp.MustCompile(`window\.open\s*\(\s*["']([^"']+)["']`),
		regexp.MustCompile(`\.navigate\s*\(\s*["']([^"']+)["']`),
		regexp.MustCompile(`\.push\s*\(\s*["']([^"']+)["']`),    // router.push
		regexp.MustCompile(`\.replace\s*\(\s*["']([^"']+)["']`), // router.replace
		regexp.MustCompile(`\.go\s*\(\s*["']([^"']+)["']`),
		regexp.MustCompile(`redirect\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`redirectTo\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`returnUrl\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`nextUrl\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`backUrl\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`jumpUrl\s*:\s*["']([^"']+)["']`),

		// ========== AJAX/Fetch 请求 ==========
		regexp.MustCompile(`\.ajax\s*\(\s*\{[^}]*url\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`\$\.get\s*\(\s*["']([^"']+)["']`),
		regexp.MustCompile(`\$\.post\s*\(\s*["']([^"']+)["']`),
		regexp.MustCompile(`\$\.getJSON\s*\(\s*["']([^"']+)["']`),
		regexp.MustCompile(`\$\.load\s*\(\s*["']([^"']+)["']`),
		regexp.MustCompile(`XMLHttpRequest[^;]*open\s*\([^,]*,\s*["']([^"']+)["']`),

		// ========== 配置对象中的路径 ==========
		regexp.MustCompile(`apiUrl\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`baseUrl\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`baseURL\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`serverUrl\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`endpoint\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`uploadUrl\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`downloadUrl\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`imageUrl\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`videoUrl\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`audioUrl\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`fileUrl\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`resourceUrl\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`staticUrl\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`cdnUrl\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`assetsUrl\s*:\s*["']([^"']+)["']`),
		regexp.MustCompile(`publicPath\s*:\s*["']([^"']+)["']`),

		// ========== 表单相关 ==========
		regexp.MustCompile(`form[^>]*action=["']([^"']+)["']`),
		regexp.MustCompile(`enctype=["'][^"']*["'][^>]*action=["']([^"']+)["']`),

		// ========== 链接/资源预加载 ==========
		regexp.MustCompile(`<link[^>]*href=["']([^"']+)["']`),
		regexp.MustCompile(`<link[^>]*rel=["']preload["'][^>]*href=["']([^"']+)["']`),
		regexp.MustCompile(`<link[^>]*rel=["']prefetch["'][^>]*href=["']([^"']+)["']`),
		regexp.MustCompile(`<link[^>]*rel=["']preconnect["'][^>]*href=["']([^"']+)["']`),
		regexp.MustCompile(`<link[^>]*rel=["']dns-prefetch["'][^>]*href=["']([^"']+)["']`),

		// ========== 注释中的路径（可能是调试信息）==========
		regexp.MustCompile(`<!--[^>]*(/[a-zA-Z0-9\-_/]+)[^>]*-->`),

		// ========== JSON 配置中的路径 ==========
		regexp.MustCompile(`"url"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"path"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"href"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"src"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"link"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"api"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"endpoint"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"action"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"redirect"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"target"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"route"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"to"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"from"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"next"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"back"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"return"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"callback"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"success"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"error"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"fail"\s*:\s*"([^"]+)"`),
		regexp.MustCompile(`"cancel"\s*:\s*"([^"]+)"`),

		// ========== 通用路径提取 ==========
		regexp.MustCompile(`["'](/api/[a-zA-Z0-9\-_/]+)["']`),
		regexp.MustCompile(`["'](/admin[a-zA-Z0-9\-_/]*)["']`),
		regexp.MustCompile(`["'](/manage[a-zA-Z0-9\-_/]*)["']`),
		regexp.MustCompile(`["'](/system[a-zA-Z0-9\-_/]*)["']`),
	}

	for _, pattern := range directPathPatterns {
		matches := pattern.FindAllStringSubmatch(htmlContent, -1)
		for _, match := range matches {
			if len(match) > 1 {
				path := match[1]
				if strings.HasPrefix(path, "/") && re.isValidRoute(path) && !seen[path] {
					routes = append(routes, path)
					seen[path] = true
				}
			}
		}
	}

	return routes
}

// ========== 🔥🔥🔥 压缩格式处理函数（支持所有常见压缩格式）==========

// decompressContent 智能检测并解压所有常见压缩格式
// 支持：gzip, Brotli, deflate, zlib, zstd, lz4
func decompressContent(body []byte, contentEncoding string, jsURL string) (string, error) {
	// 🔥 策略1：优先使用 Content-Encoding 头
	if contentEncoding != "" {
		encoding := strings.ToLower(strings.TrimSpace(contentEncoding))

		switch encoding {
		case "gzip":
			return decompressGzip(body, jsURL)
		case "br":
			return decompressBrotli(body, jsURL)
		case "deflate":
			return decompressDeflate(body, jsURL)
		case "zstd":
			return decompressZstd(body, jsURL)
		case "lz4":
			return decompressLz4(body, jsURL)
		default:
			fmt.Printf("      ⚠️ 未知的 Content-Encoding: %s\n", encoding)
		}
	}

	// 🔥 策略2：通过 Magic Number 自动检测压缩格式
	if len(body) >= 4 {
		// gzip: 0x1f 0x8b
		if body[0] == 0x1f && body[1] == 0x8b {
			return decompressGzip(body, jsURL)
		}

		// zlib: 0x78 0x9c / 0x78 0x01 / 0x78 0xda
		if body[0] == 0x78 && (body[1] == 0x9c || body[1] == 0x01 || body[1] == 0xda) {
			return decompressZlib(body, jsURL)
		}

		// zstd: 0x28 0xb5 0x2f 0xfd
		if body[0] == 0x28 && body[1] == 0xb5 && body[2] == 0x2f && body[3] == 0xfd {
			return decompressZstd(body, jsURL)
		}

		// lz4: 0x04 0x22 0x4d 0x18
		if body[0] == 0x04 && body[1] == 0x22 && body[2] == 0x4d && body[3] == 0x18 {
			return decompressLz4(body, jsURL)
		}
	}

	// 🔥 策略3：检测是否为未知压缩格式（大量不可打印字符）
	nonPrintableCount := 0
	sampleSize := 200
	if len(body) < sampleSize {
		sampleSize = len(body)
	}

	for i := 0; i < sampleSize; i++ {
		b := body[i]
		// 不可打印字符（ASCII < 32，排除 \n \r \t）
		if b < 32 && b != '\n' && b != '\r' && b != '\t' {
			nonPrintableCount++
		}
	}

	// 如果超过30%是不可打印字符，可能是压缩内容
	if float64(nonPrintableCount)/float64(sampleSize) > 0.3 {
		displayURL := jsURL
		if len(jsURL) > 30 {
			displayURL = "..." + jsURL[len(jsURL)-30:]
		}
		fmt.Printf("      ⚠️ %s: 检测到未知压缩格式（不可打印字符占比 %.1f%%），暂不支持\n",
			displayURL, float64(nonPrintableCount)/float64(sampleSize)*100)
		return "", fmt.Errorf("unknown compression format")
	}

	// 🔥 策略4：未压缩，直接返回
	return string(body), nil
}

// decompressGzip 解压 gzip 格式
func decompressGzip(body []byte, jsURL string) (string, error) {
	reader, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		displayURL := jsURL
		if len(jsURL) > 30 {
			displayURL = "..." + jsURL[len(jsURL)-30:]
		}
		fmt.Printf("      ❌ %s: gzip解压失败 - %v\n", displayURL, err)
		return "", err
	}
	defer reader.Close()

	decompressed, err := io.ReadAll(reader)
	if err != nil {
		displayURL := jsURL
		if len(jsURL) > 30 {
			displayURL = "..." + jsURL[len(jsURL)-30:]
		}
		fmt.Printf("      ❌ %s: gzip读取失败 - %v\n", displayURL, err)
		return "", err
	}

	displayURL := jsURL
	if len(jsURL) > 30 {
		displayURL = "..." + jsURL[len(jsURL)-30:]
	}
	fmt.Printf("      🔓 gzip解压成功: %s (%d bytes → %d bytes)\n",
		displayURL, len(body), len(decompressed))

	return string(decompressed), nil
}

// decompressBrotli 解压 Brotli 格式
func decompressBrotli(body []byte, jsURL string) (string, error) {
	reader := brotli.NewReader(bytes.NewReader(body))
	decompressed, err := io.ReadAll(reader)
	if err != nil {
		displayURL := jsURL
		if len(jsURL) > 30 {
			displayURL = "..." + jsURL[len(jsURL)-30:]
		}
		fmt.Printf("      ❌ %s: Brotli解压失败 - %v\n", displayURL, err)
		return "", err
	}

	displayURL := jsURL
	if len(jsURL) > 30 {
		displayURL = "..." + jsURL[len(jsURL)-30:]
	}
	fmt.Printf("      🔓 Brotli解压成功: %s (%d bytes → %d bytes)\n",
		displayURL, len(body), len(decompressed))

	return string(decompressed), nil
}

// decompressDeflate 解压 deflate 格式
func decompressDeflate(body []byte, jsURL string) (string, error) {
	reader := flate.NewReader(bytes.NewReader(body))
	defer reader.Close()

	decompressed, err := io.ReadAll(reader)
	if err != nil {
		displayURL := jsURL
		if len(jsURL) > 30 {
			displayURL = "..." + jsURL[len(jsURL)-30:]
		}
		fmt.Printf("      ❌ %s: deflate解压失败 - %v\n", displayURL, err)
		return "", err
	}

	displayURL := jsURL
	if len(jsURL) > 30 {
		displayURL = "..." + jsURL[len(jsURL)-30:]
	}
	fmt.Printf("      🔓 deflate解压成功: %s (%d bytes → %d bytes)\n",
		displayURL, len(body), len(decompressed))

	return string(decompressed), nil
}

// decompressZlib 解压 zlib 格式
func decompressZlib(body []byte, jsURL string) (string, error) {
	reader, err := zlib.NewReader(bytes.NewReader(body))
	if err != nil {
		displayURL := jsURL
		if len(jsURL) > 30 {
			displayURL = "..." + jsURL[len(jsURL)-30:]
		}
		fmt.Printf("      ❌ %s: zlib解压失败 - %v\n", displayURL, err)
		return "", err
	}
	defer reader.Close()

	decompressed, err := io.ReadAll(reader)
	if err != nil {
		displayURL := jsURL
		if len(jsURL) > 30 {
			displayURL = "..." + jsURL[len(jsURL)-30:]
		}
		fmt.Printf("      ❌ %s: zlib读取失败 - %v\n", displayURL, err)
		return "", err
	}

	displayURL := jsURL
	if len(jsURL) > 30 {
		displayURL = "..." + jsURL[len(jsURL)-30:]
	}
	fmt.Printf("      🔓 zlib解压成功: %s (%d bytes → %d bytes)\n",
		displayURL, len(body), len(decompressed))

	return string(decompressed), nil
}

// decompressZstd 解压 zstd 格式
func decompressZstd(body []byte, jsURL string) (string, error) {
	decoder, err := zstd.NewReader(bytes.NewReader(body))
	if err != nil {
		displayURL := jsURL
		if len(jsURL) > 30 {
			displayURL = "..." + jsURL[len(jsURL)-30:]
		}
		fmt.Printf("      ❌ %s: zstd解压失败 - %v\n", displayURL, err)
		return "", err
	}
	defer decoder.Close()

	decompressed, err := io.ReadAll(decoder)
	if err != nil {
		displayURL := jsURL
		if len(jsURL) > 30 {
			displayURL = "..." + jsURL[len(jsURL)-30:]
		}
		fmt.Printf("      ❌ %s: zstd读取失败 - %v\n", displayURL, err)
		return "", err
	}

	displayURL := jsURL
	if len(jsURL) > 30 {
		displayURL = "..." + jsURL[len(jsURL)-30:]
	}
	fmt.Printf("      🔓 zstd解压成功: %s (%d bytes → %d bytes)\n",
		displayURL, len(body), len(decompressed))

	return string(decompressed), nil
}

// decompressLz4 解压 lz4 格式
func decompressLz4(body []byte, jsURL string) (string, error) {
	reader := lz4.NewReader(bytes.NewReader(body))
	decompressed, err := io.ReadAll(reader)
	if err != nil {
		displayURL := jsURL
		if len(jsURL) > 30 {
			displayURL = "..." + jsURL[len(jsURL)-30:]
		}
		fmt.Printf("      ❌ %s: lz4解压失败 - %v\n", displayURL, err)
		return "", err
	}

	displayURL := jsURL
	if len(jsURL) > 30 {
		displayURL = "..." + jsURL[len(jsURL)-30:]
	}
	fmt.Printf("      🔓 lz4解压成功: %s (%d bytes → %d bytes)\n",
		displayURL, len(body), len(decompressed))

	return string(decompressed), nil
}
