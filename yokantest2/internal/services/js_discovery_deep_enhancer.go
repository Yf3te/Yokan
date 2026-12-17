package services

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

// 🔥 深度JS发现增强器 - 完全重写，采用JSFinder + Packer-InfoFinder的核心策略
// 核心流程：
// 1. 解析HTML，找到所有<script>标签
// 2. 有src的：收集URL，下载JS内容
// 3. 内联脚本：收集文本内容
// 4. 对所有内容运行Webpack chunk映射表提取 + LinkFinder风格URL提取
// 5. 递归处理新发现的JS文件

// 预编译正则（全局复用，避免重复编译）
var (
	// 提取<script>标签：有src和内联两种
	reScriptTagAll = regexp.MustCompile(`(?is)<script([^>]*)>(.*?)</script>`)
	reScriptSrc    = regexp.MustCompile(`(?i)src\s*=\s*["']([^"']+)["']`)

	// LinkFinder风格：从JS内容中提取URL/路径（来自GerbenJavado/LinkFinder）
	reLinkFinder = regexp.MustCompile(
		`(?:"|')` +
			`(` +
			`(?:[a-zA-Z]{1,10}://|//)` + // scheme URLs
			`[^"'/]{1,}\.` +
			`[a-zA-Z]{2,}[^"']{0,}` +
			`|` +
			`(?:/|\.\./|\./)` + // absolute/relative paths
			`[^"'><,;| *()(%%$^/\\\[\]]` +
			`[^"'><,;|()]{1,}` +
			`|` +
			`[a-zA-Z0-9_\-/]{1,}/` + // paths with /
			`[a-zA-Z0-9_\-/]{1,}` +
			`\.(?:js|json|xml|config|env|yml|yaml|txt|log|sql|bak|php|asp|jsp)` +
			`(?:\?[^"']{0,}|)` +
			`|` +
			`[a-zA-Z0-9_\-]{1,}` + // filenames with extensions
			`\.(?:js)` +
			`(?:\?[^"']{0,}|)` +
			`)` +
			`(?:"|')`)

	// chunk映射表条目: "chunk-xxx":"hash" 或 chunk-xxx:"hash"
	reChunkEntry = regexp.MustCompile(
		`["']?([A-Za-z0-9_/\-]+)["']?\s*:\s*["']([a-f0-9]{6,16})["']`)

	// 内联脚本中的src=引用（Packer-InfoFinder的scriptCrawling）
	reInlineSrcRef = regexp.MustCompile(`(?i)src\s*=\s*["'](.*?\.js)["']`)

	// createElement('script') + .src = 'url' 模式
	reCreateScript = regexp.MustCompile(
		`(?s)createElement\s*\(\s*["']script["']\s*\)[\s\S]{0,200}?` +
			`\.src\s*=\s*["']([^"']+)["']`)

	// 直接的.js文件引用
	reDirectJSRef = regexp.MustCompile(`["']((?:\./|/|https?://)[^"'\s]+\.js)["']`)

	// 🔥 新增：RouteExtractor同款inlinePattern - 匹配引号内的.js引用
	reInlineJSURL = regexp.MustCompile(`["']([^"']+\.js)["']`)

	// 🔥 新增：相对JS路径（如 "js/app.db15fd0c.js" 或 "./components/index.js"）
	reRelativeJSPath = regexp.MustCompile(
		`["']((?:\./|js/|static/|assets/|dist/|build/|lib/|vendor/|chunk/)[^"'\s]+\.js)["']`)

	// 🔥 Packer-InfoFinder: iframe/frame src 提取
	reIframeSrc = regexp.MustCompile(`(?i)<(?:iframe|frame)[^>]+src\s*=\s*["']([^"']+)["']`)

	// 🔥 Packer-InfoFinder: .setAttribute('src', '...') 模式
	reSetAttributeSrc = regexp.MustCompile(
		`(?i)\.setAttribute\s*\(\s*["']src["']\s*,\s*["']([^"']+)["']\s*\)`)

	// 🔥 Packer-InfoFinder: iframe.src = '...' / frame.src = '...' 模式
	reIframeSrcAssign = regexp.MustCompile(
		`(?i)(?:iframe|frame)\s*\.\s*src\s*=\s*["']([^"']+)["']`)
)

// isTemplateVariable 检查URL是否包含模板变量（应被过滤）
func isTemplateVariable(s string) bool {
	if strings.Contains(s, "+") || strings.Contains(s, "${") {
		return true
	}
	if strings.Contains(s, "\\x") || strings.Contains(s, "\\u") {
		return true
	}
	if strings.HasSuffix(s, "/.js") || s == ".js" || s == "" {
		return true
	}
	// 单字母文件名（如 t.js, e.js — 压缩后的变量名）
	parts := strings.Split(s, "/")
	lastPart := parts[len(parts)-1]
	name := strings.TrimSuffix(lastPart, ".js")
	if strings.HasSuffix(lastPart, ".js") && len(name) <= 1 {
		return true
	}
	return false
}

// JSDiscoveryDeepEnhancer 深度JS发现增强器
type JSDiscoveryDeepEnhancer struct {
	httpClient     *http.Client
	targetURL      string
	baseHost       string
	rootDomain     string
	discoveredJS   map[string]bool   // 已下载分析过的JS URL
	jsContents     map[string]string // URL -> 内容缓存
	visitedIframes map[string]bool   // 🔥 Packer-InfoFinder: 已访问的iframe URL
	mu             sync.RWMutex
	maxRecursion   int
	globalLimiter  chan struct{}
}

// NewJSDiscoveryDeepEnhancer 创建深度JS发现增强器
func NewJSDiscoveryDeepEnhancer(httpClient *http.Client, targetURL string, globalLimiter chan struct{}) *JSDiscoveryDeepEnhancer {
	parsedURL, _ := url.Parse(targetURL)
	host := parsedURL.Host
	parts := strings.Split(strings.Split(host, ":")[0], ".")
	rootDomain := host
	if len(parts) >= 2 {
		rootDomain = strings.Join(parts[len(parts)-2:], ".")
	}
	return &JSDiscoveryDeepEnhancer{
		httpClient:     httpClient,
		targetURL:      targetURL,
		baseHost:       host,
		rootDomain:     rootDomain,
		discoveredJS:   make(map[string]bool),
		jsContents:     make(map[string]string),
		visitedIframes: make(map[string]bool),
		maxRecursion:   3,
		globalLimiter:  globalLimiter,
	}
}

// DiscoverAllJS 发现所有JS文件（JSFinder + Packer-InfoFinder策略）
func (d *JSDiscoveryDeepEnhancer) DiscoverAllJS(ctx context.Context, htmlContent string) []string {
	fmt.Printf("🔍 [深度JS发现] 开始JSFinder+Packer策略...\n")
	fmt.Printf("    📝 HTML内容长度: %d bytes\n", len(htmlContent))

	// 🔥🔥🔥 步骤0：检测JS重定向（window.location / meta refresh / redirectUrl）
	// 很多站点首页只有一个JS重定向到真正的SPA入口页面
	htmlContent = d.followJSRedirect(ctx, htmlContent)

	allJS := make(map[string]bool)

	// === 步骤1：解析HTML中所有<script>标签 ===
	externalJSURLs, inlineScriptContents := d.parseScriptTags(htmlContent)
	fmt.Printf("    📄 [步骤1] <script>标签: %d个外部JS, %d个内联脚本\n",
		len(externalJSURLs), len(inlineScriptContents))

	for _, jsURL := range externalJSURLs {
		allJS[jsURL] = true
	}

	// === 步骤2：下载所有外部JS文件内容 ===
	type jsWithURL struct {
		url     string
		content string
	}
	var allContents []jsWithURL
	for _, s := range inlineScriptContents {
		allContents = append(allContents, jsWithURL{url: "", content: s})
	}

	for _, jsURL := range externalJSURLs {
		content, err := d.downloadJS(ctx, jsURL)
		if err != nil {
			fmt.Printf("      ⚠️ 下载失败: %s - %v\n", extractFilename(jsURL), err)
			continue
		}
		allContents = append(allContents, jsWithURL{url: jsURL, content: content})
		fmt.Printf("      ✓ 下载: %s (%d bytes)\n", extractFilename(jsURL), len(content))
	}

	// === 步骤3：从所有内容中提取JS引用 ===
	// 🔥 关键：也把整个HTML作为内容源（RouteExtractor的inlinePattern就是在整个HTML上运行的）
	// 因为某些JS URL可能不在<script>标签body内，而是在HTML属性或其他位置
	var plainContents []string
	plainContents = append(plainContents, htmlContent) // 🔥 整个HTML也作为提取源
	for _, c := range allContents {
		plainContents = append(plainContents, c.content)
	}
	newJSFromContent := d.extractJSURLsFromContents(plainContents)
	fmt.Printf("    📄 [步骤3] 从内容中提取JS引用: %d个\n", len(newJSFromContent))
	for _, jsURL := range newJSFromContent {
		allJS[jsURL] = true
	}

	// === 步骤4：Webpack chunk映射表提取（平衡括号算法） ===
	chunkCount := 0
	for _, c := range allContents {
		chunks := d.extractWebpackChunksWithSource(c.content, c.url)
		for _, chunkURL := range chunks {
			if !allJS[chunkURL] {
				allJS[chunkURL] = true
				chunkCount++
			}
		}
	}
	fmt.Printf("    📄 [步骤4] Webpack chunk映射表: %d个chunk\n", chunkCount)

	// === 步骤4.5：Iframe递归JS发现（Packer-InfoFinder策略） ===
	iframeURLs := d.extractIframeURLs(htmlContent)
	if len(iframeURLs) > 0 {
		fmt.Printf("    🖼️ [步骤4.5] 发现 %d 个iframe，开始递归解析...\n", len(iframeURLs))
		for _, iframeURL := range iframeURLs {
			d.parseIframeRecursive(ctx, iframeURL, 0, allJS)
		}
		fmt.Printf("    🖼️ [步骤4.5] Iframe递归解析完成\n")
	}

	// === 步骤5：递归分析新发现的JS文件 ===
	d.recursiveDiscover(ctx, allJS, 0)

	result := make([]string, 0, len(allJS))
	for jsURL := range allJS {
		result = append(result, jsURL)
	}

	fmt.Printf("✅ [深度JS发现] 总计发现 %d 个JS文件\n", len(result))
	return result
}

// parseScriptTags 解析HTML中所有<script>标签
// 🔥 修复:使用与RouteExtractor相同的多模式匹配策略,不依赖</script>闭合标签
func (d *JSDiscoveryDeepEnhancer) parseScriptTags(htmlContent string) ([]string, []string) {
	var externalURLs []string
	var inlineContents []string
	seen := make(map[string]bool)

	// 🔥 多种 script 标签匹配模式(与RouteExtractor一致)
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
				// 🔥 修复：去掉可能残留的引号（无引号正则可能匹配到 "path" 包含引号）
				src = strings.Trim(src, `"'`)
				if src == "" || src == "#" || strings.HasSuffix(src, ".css") {
					continue
				}

				jsURL := d.resolveURL(src)
				if jsURL != "" && !seen[jsURL] {
					seen[jsURL] = true
					externalURLs = append(externalURLs, jsURL)
					fmt.Printf("      ✓ [步骤1] 发现外部JS: %s\n", jsURL)
				}
			}
		}
	}

	// 🔥 提取内联脚本内容(仍使用原有逻辑)
	inlineMatches := reScriptTagAll.FindAllStringSubmatch(htmlContent, -1)
	for _, match := range inlineMatches {
		if len(match) >= 3 {
			attrs := match[1]
			body := match[2]
			// 只收集没有src属性的内联脚本
			if !strings.Contains(attrs, "src=") && len(strings.TrimSpace(body)) > 50 {
				inlineContents = append(inlineContents, body)
			}
		}
	}

	return externalURLs, inlineContents
}

// downloadJS 下载JS内容（支持gzip/brotli解压）
func (d *JSDiscoveryDeepEnhancer) downloadJS(ctx context.Context, jsURL string) (string, error) {
	d.mu.RLock()
	if content, ok := d.jsContents[jsURL]; ok {
		d.mu.RUnlock()
		return content, nil
	}
	d.mu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, "GET", jsURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")

	if d.globalLimiter != nil {
		d.globalLimiter <- struct{}{}
		defer func() { <-d.globalLimiter }()
	}

	resp, err := d.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	if err != nil {
		return "", err
	}

	content, decompErr := decompressContent(bodyBytes, resp.Header.Get("Content-Encoding"), jsURL)
	if decompErr != nil {
		content = string(bodyBytes)
	}

	d.mu.Lock()
	d.jsContents[jsURL] = content
	d.discoveredJS[jsURL] = true
	d.mu.Unlock()

	return content, nil
}

// resolveURL 将相对/协议相对URL解析为完整URL
func (d *JSDiscoveryDeepEnhancer) resolveURL(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}
	if strings.HasPrefix(rawURL, "http://") || strings.HasPrefix(rawURL, "https://") {
		if d.isSameSite(rawURL) {
			return rawURL
		}
		return ""
	}
	if strings.HasPrefix(rawURL, "//") {
		parsed, _ := url.Parse(d.targetURL)
		fullURL := parsed.Scheme + ":" + rawURL
		if d.isSameSite(fullURL) {
			return fullURL
		}
		return ""
	}
	if strings.HasPrefix(rawURL, "/") {
		parsed, _ := url.Parse(d.targetURL)
		return fmt.Sprintf("%s://%s%s", parsed.Scheme, parsed.Host, rawURL)
	}
	parsed, _ := url.Parse(d.targetURL)
	basePath := parsed.Path
	lastSlash := strings.LastIndex(basePath, "/")
	if lastSlash >= 0 {
		return fmt.Sprintf("%s://%s%s%s", parsed.Scheme, parsed.Host, basePath[:lastSlash+1], rawURL)
	}
	return fmt.Sprintf("%s://%s/%s", parsed.Scheme, parsed.Host, rawURL)
}

// isSameSite 检查URL是否属于同站点（同根域名）
func (d *JSDiscoveryDeepEnhancer) isSameSite(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := strings.Split(parsed.Host, ":")[0]
	// 🔥 修复：host本身就是rootDomain也算同站（如 m.hellobike.com 与 hellobike.com）
	return host == strings.Split(d.baseHost, ":")[0] ||
		host == d.rootDomain ||
		strings.HasSuffix(host, "."+d.rootDomain)
}

// extractJSURLsFromContents 从所有JS内容中提取.js文件引用
// 🔥 重写：添加inlinePattern + publicPath组合 + 模板变量过滤
func (d *JSDiscoveryDeepEnhancer) extractJSURLsFromContents(contents []string) []string {
	jsURLs := make(map[string]bool)

	for _, content := range contents {
		if len(content) == 0 {
			continue
		}

		// 🔥 先提取publicPath（用于方法6组合相对路径）
		publicPath := d.extractPublicPath(content)

		// 方法1：LinkFinder风格提取（带模板变量过滤）
		for _, match := range reLinkFinder.FindAllStringSubmatch(content, -1) {
			if len(match) >= 2 && strings.HasSuffix(strings.ToLower(match[1]), ".js") {
				if isTemplateVariable(match[1]) {
					continue
				}
				jsURL := d.resolveURL(match[1])
				if jsURL != "" {
					jsURLs[jsURL] = true
				}
			}
		}

		// 方法2：直接.js引用（带模板变量过滤）
		for _, match := range reDirectJSRef.FindAllStringSubmatch(content, -1) {
			if len(match) >= 2 && !strings.HasSuffix(match[1], ".js.map") {
				if isTemplateVariable(match[1]) {
					continue
				}
				jsURL := d.resolveURL(match[1])
				if jsURL != "" {
					jsURLs[jsURL] = true
				}
			}
		}

		// 方法3：内联src=引用（带模板变量过滤）
		for _, match := range reInlineSrcRef.FindAllStringSubmatch(content, -1) {
			if len(match) >= 2 && !isTemplateVariable(match[1]) {
				jsURL := d.resolveURL(match[1])
				if jsURL != "" {
					jsURLs[jsURL] = true
				}
			}
		}

		// 方法4：createElement('script').src 模式
		for _, match := range reCreateScript.FindAllStringSubmatch(content, -1) {
			if len(match) >= 2 && !isTemplateVariable(match[1]) {
				jsURL := d.resolveURL(match[1])
				if jsURL != "" {
					jsURLs[jsURL] = true
				}
			}
		}

		// 🔥 方法4.1：Packer-InfoFinder setAttribute('src', '...') 模式
		for _, match := range reSetAttributeSrc.FindAllStringSubmatch(content, -1) {
			if len(match) >= 2 && strings.HasSuffix(match[1], ".js") && !isTemplateVariable(match[1]) {
				jsURL := d.resolveURL(match[1])
				if jsURL != "" {
					jsURLs[jsURL] = true
				}
			}
		}

		// 🔥 方法4.2：Packer-InfoFinder iframe.src = '...' 模式
		for _, match := range reIframeSrcAssign.FindAllStringSubmatch(content, -1) {
			if len(match) >= 2 && strings.HasSuffix(match[1], ".js") && !isTemplateVariable(match[1]) {
				jsURL := d.resolveURL(match[1])
				if jsURL != "" {
					jsURLs[jsURL] = true
				}
			}
		}

		// 🔥 方法5：RouteExtractor同款inlinePattern
		// 匹配所有 "xxx.js" 引用
		method5Matches := reInlineJSURL.FindAllStringSubmatch(content, -1)
		for _, match := range method5Matches {
			if len(match) >= 2 {
				src := match[1]
				if isTemplateVariable(src) {
					continue
				}
				// 以 / http // 开头的直接解析
				if strings.HasPrefix(src, "/") || strings.HasPrefix(src, "http") || strings.HasPrefix(src, "//") {
					jsURL := d.resolveURL(src)
					if jsURL != "" {
						jsURLs[jsURL] = true
					}
				} else if strings.HasPrefix(src, "./") && publicPath != "" {
					// 🔥🔥🔥 关键修复：./ 开头的相对路径用 publicPath 拼接
					// 如 "./transfer_browser/style/index.js" + publicPath "https://xxx/spa/main/"
					relPath := strings.TrimPrefix(src, "./")
					fullURL := publicPath + relPath
					if d.isSameSite(fullURL) {
						jsURLs[fullURL] = true
					}
				} else if strings.HasPrefix(src, "./") {
					// 没有publicPath时，用targetURL解析
					jsURL := d.resolveURL(src)
					if jsURL != "" {
						jsURLs[jsURL] = true
					}
				}
			}
		}

		// 🔥 方法6：publicPath + 相对JS路径组合
		// 从内联脚本中找到 "js/app.db15fd0c.js" 等相对路径
		// 与 publicPath 组合成完整URL
		// 🔥 修复：即使没有publicPath，也尝试用targetURL解析相对路径
		method6Matches := reRelativeJSPath.FindAllStringSubmatch(content, -1)
		if len(method6Matches) > 0 {
			fmt.Printf("      🔍 [方法6] reRelativeJSPath匹配: %d个\n", len(method6Matches))
		}
		for _, match := range method6Matches {
			if len(match) >= 2 && !isTemplateVariable(match[1]) {
				relPath := match[1]
				fmt.Printf("        - 匹配到相对路径: %q\n", relPath)
				var fullURL string
				if publicPath != "" {
					// 优先使用publicPath
					fullURL = publicPath + relPath
					fmt.Printf("          → 使用publicPath: %q\n", fullURL)
				} else {
					// fallback：用targetURL解析
					fullURL = d.resolveURL("/" + relPath)
					fmt.Printf("          → 使用targetURL解析: %q\n", fullURL)
				}
				if fullURL != "" && d.isSameSite(fullURL) {
					jsURLs[fullURL] = true
				}
			}
		}
	}

	result := make([]string, 0, len(jsURLs))
	for jsURL := range jsURLs {
		result = append(result, jsURL)
	}
	return result
}

// chunkMapEntry chunk映射表条目
type chunkMapEntry struct {
	name string
	hash string
}

// chunkMapResult chunk映射表结果
type chunkMapResult struct {
	basePath string
	entries  []chunkMapEntry
}

// extractWebpackChunksWithSource 从JS内容中提取Webpack chunk映射表
// 使用平衡括号算法，不依赖正则匹配嵌套结构
func (d *JSDiscoveryDeepEnhancer) extractWebpackChunksWithSource(jsContent string, sourceJSURL string) []string {
	var chunkURLs []string
	seen := make(map[string]bool)

	// 调试：搜索Webpack特征关键字
	hasChunkKeyword := strings.Contains(jsContent, "chunk-")
	hasJsConcat := strings.Contains(jsContent, `+".js"`) || strings.Contains(jsContent, `+'.js'`)
	if hasChunkKeyword || hasJsConcat {
		fmt.Printf("      🔍 [Webpack特征] chunk关键字=%v, .js拼接=%v\n",
			hasChunkKeyword, hasJsConcat)
	}

	// 🔥 提取 publicPath（Webpack构建工具的资源根路径）
	// 格式: __webpack_require__.p = "https://..." 或 e.p = "https://..."
	publicPath := d.extractPublicPath(jsContent)
	if publicPath != "" {
		fmt.Printf("      🌐 [publicPath] %s\n", publicPath)
	}

	// 使用平衡括号算法找到所有chunk映射表
	chunkMaps := d.findChunkMapsBalanced(jsContent)
	fmt.Printf("      📊 [Webpack] 平衡括号扫描结果: %d个映射表\n", len(chunkMaps))
	for _, cm := range chunkMaps {
		for _, entry := range cm.entries {
			chunkFilename := cm.basePath + entry.name + "." + entry.hash + ".js"
			var chunkURL string
			if publicPath != "" {
				// 优先使用 publicPath 解析
				chunkURL = publicPath + chunkFilename
			} else {
				chunkURL = d.resolveChunkURLFromSource(chunkFilename, sourceJSURL)
			}
			if chunkURL != "" && !seen[chunkURL] {
				seen[chunkURL] = true
				chunkURLs = append(chunkURLs, chunkURL)
			}
		}
	}

	return chunkURLs
}

// extractPublicPath 从JS内容中提取Webpack publicPath
// 匹配: __webpack_require__.p = "url" 或 x.p = "url"
// 🔥 修复：支持相对路径的publicPath（如 "/AppHelloMallWeb/PRO/1.0.0/"）
func (d *JSDiscoveryDeepEnhancer) extractPublicPath(jsContent string) string {
	// 优先匹配完整URL
	rePublicPathFull := regexp.MustCompile(
		`(?:__webpack_require__\.p|\w\.p)\s*=\s*["'](https?://[^"']+/)["']`)
	match := rePublicPathFull.FindStringSubmatch(jsContent)
	if match != nil && len(match) >= 2 {
		return match[1]
	}

	// 🔥 fallback：匹配相对路径（以/开头）
	rePublicPathRelative := regexp.MustCompile(
		`(?:__webpack_require__\.p|\w\.p)\s*=\s*["'](/[^"']+/)["']`)
	match = rePublicPathRelative.FindStringSubmatch(jsContent)
	if match != nil && len(match) >= 2 {
		// 转换为完整URL
		parsed, _ := url.Parse(d.targetURL)
		return fmt.Sprintf("%s://%s%s", parsed.Scheme, parsed.Host, match[1])
	}

	return ""
}

// findChunkMapsBalanced 使用平衡括号算法找到所有chunk映射表
func (d *JSDiscoveryDeepEnhancer) findChunkMapsBalanced(jsContent string) []chunkMapResult {
	var results []chunkMapResult
	contentLen := len(jsContent)

	// 性能优化：只在包含chunk-关键字时才扫描
	if !strings.Contains(jsContent, "chunk-") {
		return results
	}

	// 性能优化：对于超大文件(>2MB)，只扫描前500KB（chunk映射表通常在文件开头）
	scanLen := contentLen
	if scanLen > 2*1024*1024 {
		scanLen = 500 * 1024
	}

	for i := 0; i < scanLen; i++ {
		if jsContent[i] != '{' {
			continue
		}
		// 快速预检：向后看一小段，是否包含chunk-
		previewEnd := i + 5000
		if previewEnd > contentLen {
			previewEnd = contentLen
		}
		preview := jsContent[i:previewEnd]
		if !strings.Contains(preview, "chunk-") {
			continue
		}

		// 平衡括号找到匹配的 }
		depth := 1
		j := i + 1
		for j < contentLen && depth > 0 {
			switch jsContent[j] {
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
		block := jsContent[i+1 : j-1]
		blockLen := len(block)
		if blockLen < 20 || blockLen > 50000 {
			i = j - 1
			continue
		}
		if !strings.Contains(block, "chunk-") {
			i = j - 1
			continue
		}

		entries := reChunkEntry.FindAllStringSubmatch(block, -1)
		if len(entries) < 3 {
			i = j - 1
			continue
		}

		// 检查是否大部分key包含"chunk-"
		chunkKeyCount := 0
		for _, e := range entries {
			if strings.Contains(e[1], "chunk-") {
				chunkKeyCount++
			}
		}
		if chunkKeyCount < len(entries)/2 {
			i = j - 1
			continue
		}

		basePath := d.inferBasePath(jsContent, i)
		var chunkEntries []chunkMapEntry
		for _, e := range entries {
			if len(e) >= 3 {
				chunkEntries = append(chunkEntries, chunkMapEntry{name: e[1], hash: e[2]})
			}
		}

		fmt.Printf("      🗺️ [平衡括号] chunk映射表: %d个条目, basePath=%q\n",
			len(chunkEntries), basePath)
		results = append(results, chunkMapResult{basePath: basePath, entries: chunkEntries})
		i = j - 1
	}
	return results
}

// inferBasePath 从 { 前面的上下文推断basePath
func (d *JSDiscoveryDeepEnhancer) inferBasePath(jsContent string, bracePos int) string {
	start := bracePos - 200
	if start < 0 {
		start = 0
	}
	context := jsContent[start:bracePos]
	reBasePath := regexp.MustCompile(`["']([^"']*?js/?)["']`)
	matches := reBasePath.FindAllStringSubmatch(context, -1)
	if len(matches) > 0 {
		return matches[len(matches)-1][1]
	}
	return "js/"
}

// resolveChunkURLFromSource 基于源JS文件URL解析chunk URL
func (d *JSDiscoveryDeepEnhancer) resolveChunkURLFromSource(chunkFilename string, sourceJSURL string) string {
	if strings.HasPrefix(chunkFilename, "http://") || strings.HasPrefix(chunkFilename, "https://") {
		return chunkFilename
	}
	baseURL := d.targetURL
	if sourceJSURL != "" {
		baseURL = sourceJSURL
	}
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	if strings.HasPrefix(chunkFilename, "/") {
		return fmt.Sprintf("%s://%s%s", parsed.Scheme, parsed.Host, chunkFilename)
	}
	basePath := parsed.Path
	lastSlash := strings.LastIndex(basePath, "/")
	if lastSlash >= 0 {
		return fmt.Sprintf("%s://%s%s%s", parsed.Scheme, parsed.Host, basePath[:lastSlash+1], chunkFilename)
	}
	return fmt.Sprintf("%s://%s/%s", parsed.Scheme, parsed.Host, chunkFilename)
}

// recursiveDiscover 递归发现新JS文件（下载→提取→再下载）
func (d *JSDiscoveryDeepEnhancer) recursiveDiscover(ctx context.Context, allJS map[string]bool, depth int) {
	if depth >= d.maxRecursion {
		return
	}

	var toDownload []string
	d.mu.RLock()
	for jsURL := range allJS {
		if !d.discoveredJS[jsURL] {
			toDownload = append(toDownload, jsURL)
		}
	}
	d.mu.RUnlock()

	if len(toDownload) == 0 {
		return
	}

	fmt.Printf("    🔄 [递归层%d] 下载 %d 个新JS文件...\n", depth+1, len(toDownload))

	type dlResult struct {
		url     string
		content string
	}
	var newContents []dlResult
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, jsURL := range toDownload {
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			content, err := d.downloadJS(ctx, u)
			if err != nil {
				fmt.Printf("      ⚠️ [递归层%d] 下载失败: %s - %v\n", depth+1, extractFilename(u), err)
				return
			}
			fmt.Printf("      ✓ [递归层%d] 下载成功: %s (%d bytes)\n", depth+1, extractFilename(u), len(content))
			mu.Lock()
			newContents = append(newContents, dlResult{url: u, content: content})
			mu.Unlock()
		}(jsURL)
	}
	wg.Wait()

	if len(newContents) == 0 {
		fmt.Printf("    ⚠️ [递归层%d] 所有下载失败，停止递归\n", depth+1)
		return
	}

	// 从新内容中提取JS引用
	var plainContents []string
	for _, c := range newContents {
		plainContents = append(plainContents, c.content)
	}
	newJSURLs := d.extractJSURLsFromContents(plainContents)
	newCount := 0
	for _, jsURL := range newJSURLs {
		if !allJS[jsURL] {
			allJS[jsURL] = true
			newCount++
		}
	}

	// 从新内容中提取Webpack chunks（带源URL）
	for _, c := range newContents {
		chunks := d.extractWebpackChunksWithSource(c.content, c.url)
		for _, chunkURL := range chunks {
			if !allJS[chunkURL] {
				allJS[chunkURL] = true
				newCount++
			}
		}
	}

	if newCount > 0 {
		fmt.Printf("    🔄 [递归层%d] 额外发现 %d 个JS，继续递归...\n", depth+1, newCount)
		d.recursiveDiscover(ctx, allJS, depth+1)
	}
}

// 🔥🔥🔥 JS重定向检测正则（预编译）
var (
	// window.location.href = "url" / window.location = "url"
	reJSRedirectLocation = regexp.MustCompile(
		`(?i)window\.(?:location\.href|location)\s*=\s*["']([^"']+)["']`)
	// var redirectUrl = "url"; ... location.href = redirectUrl
	reJSRedirectVar = regexp.MustCompile(
		`(?i)(?:redirect(?:Url|URL|_url)|jumpUrl|jump_url|goto_url|returnUrl)\s*=\s*["']([^"']+)["']`)
	// location.replace("url")
	reJSRedirectReplace = regexp.MustCompile(
		`(?i)location\.replace\s*\(\s*["']([^"']+)["']\s*\)`)
	// <meta http-equiv="refresh" content="0;url=xxx">
	reMetaRefresh = regexp.MustCompile(
		`(?i)<meta[^>]+http-equiv\s*=\s*["']refresh["'][^>]+content\s*=\s*["'][^"']*url\s*=\s*([^"'\s>]+)`)
)

// followJSRedirect 检测并跟随JS重定向
// 如果HTML中包含JS重定向到同站点的另一个页面，下载那个页面并返回新HTML
// 这解决了很多站点首页只有一个JS重定向到真正SPA入口的问题
func (d *JSDiscoveryDeepEnhancer) followJSRedirect(ctx context.Context, htmlContent string) string {
	// 只对小HTML页面检测（大页面通常是真正的内容页）
	if len(htmlContent) > 20000 {
		return htmlContent
	}

	var redirectURL string

	// 检测各种重定向模式
	patterns := []*regexp.Regexp{reJSRedirectLocation, reJSRedirectVar, reJSRedirectReplace, reMetaRefresh}
	for _, p := range patterns {
		if match := p.FindStringSubmatch(htmlContent); len(match) >= 2 {
			candidate := strings.TrimSpace(match[1])
			// 过滤掉包含变量拼接的URL
			if strings.Contains(candidate, "+") || strings.Contains(candidate, "${") {
				continue
			}
			// 必须是路径或完整URL
			if strings.HasPrefix(candidate, "/") || strings.HasPrefix(candidate, "http") {
				redirectURL = candidate
				break
			}
		}
	}

	if redirectURL == "" {
		return htmlContent
	}

	// 解析为完整URL
	fullURL := d.resolveURL(redirectURL)
	if fullURL == "" || !d.isSameSite(fullURL) {
		return htmlContent
	}

	fmt.Printf("    🔄 [JS重定向] 检测到重定向: %s\n", fullURL)

	// 下载重定向目标页面
	newHTML, err := d.downloadJS(ctx, fullURL)
	if err != nil || len(newHTML) == 0 {
		fmt.Printf("    ⚠️ [JS重定向] 下载失败: %v\n", err)
		return htmlContent
	}

	// 如果新页面比原页面大，说明是真正的内容页
	if len(newHTML) > len(htmlContent) {
		fmt.Printf("    ✅ [JS重定向] 成功获取重定向页面: %d bytes (原: %d bytes)\n",
			len(newHTML), len(htmlContent))
		// 更新targetURL为重定向后的URL
		d.targetURL = fullURL
		parsed, _ := url.Parse(fullURL)
		if parsed != nil {
			d.baseHost = parsed.Host
		}
		// 合并：返回新HTML，但也保留原HTML中的JS引用
		return newHTML + "\n" + htmlContent
	}

	return htmlContent
}

// extractFilename 从URL中提取文件名（用于日志）
func extractFilename(urlStr string) string {
	parsed, err := url.Parse(urlStr)
	if err != nil {
		return urlStr
	}
	parts := strings.Split(parsed.Path, "/")
	if len(parts) > 0 {
		return parts[len(parts)-1]
	}
	return urlStr
}

// GetJSContents 公开已下载的JS内容（供敏感信息扫描使用）
func (d *JSDiscoveryDeepEnhancer) GetJSContents() map[string]string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	result := make(map[string]string, len(d.jsContents))
	for k, v := range d.jsContents {
		result[k] = v
	}
	return result
}

// extractIframeURLs 从HTML中提取所有iframe/frame的src URL
// 🔥 Packer-InfoFinder: IframeParser 的核心逻辑
func (d *JSDiscoveryDeepEnhancer) extractIframeURLs(htmlContent string) []string {
	var urls []string
	seen := make(map[string]bool)

	matches := reIframeSrc.FindAllStringSubmatch(htmlContent, -1)
	for _, match := range matches {
		if len(match) < 2 {
			continue
		}
		src := strings.TrimSpace(match[1])
		if src == "" || strings.HasPrefix(src, "about:") || strings.HasPrefix(src, "javascript:") {
			continue
		}
		iframeURL := d.resolveURL(src)
		if iframeURL != "" && !seen[iframeURL] && d.isSameSite(iframeURL) {
			seen[iframeURL] = true
			urls = append(urls, iframeURL)
		}
	}
	return urls
}

// parseIframeRecursive 递归解析iframe中的JS文件
// 🔥 Packer-InfoFinder: 最大3层递归，与IframeParser.py一致
func (d *JSDiscoveryDeepEnhancer) parseIframeRecursive(
	ctx context.Context, iframeURL string, depth int, allJS map[string]bool,
) {
	if depth >= 3 {
		return
	}
	d.mu.Lock()
	if d.visitedIframes[iframeURL] {
		d.mu.Unlock()
		return
	}
	d.visitedIframes[iframeURL] = true
	d.mu.Unlock()

	fmt.Printf("      🖼️ [Iframe层%d] 解析: %s\n", depth, extractFilename(iframeURL))

	// 下载iframe页面内容
	iframeHTML, err := d.downloadJS(ctx, iframeURL)
	if err != nil {
		fmt.Printf("      ⚠️ [Iframe层%d] 下载失败: %v\n", depth, err)
		return
	}

	// 从iframe HTML中提取JS文件
	externalJS, inlineScripts := d.parseScriptTags(iframeHTML)
	for _, jsURL := range externalJS {
		allJS[jsURL] = true
	}

	// 分析内联脚本中的JS引用
	if len(inlineScripts) > 0 {
		newJS := d.extractJSURLsFromContents(inlineScripts)
		for _, jsURL := range newJS {
			allJS[jsURL] = true
		}
	}

	fmt.Printf("      🖼️ [Iframe层%d] 发现 %d 个JS文件\n", depth, len(externalJS))

	// 递归处理嵌套iframe
	nestedIframes := d.extractIframeURLs(iframeHTML)
	for _, nestedURL := range nestedIframes {
		d.parseIframeRecursive(ctx, nestedURL, depth+1, allJS)
	}
}
