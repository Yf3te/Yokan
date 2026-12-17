package services

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/PuerkitoBio/goquery"
)

// JSFinderCompleteProcessor 完整的JSFinder风格处理器
// 参考 JSFinder.py 的 find_by_url 函数（第101-145行）
type JSFinderCompleteProcessor struct {
	targetURL        *url.URL
	targetHost       string
	baseDomain       string
	blacklistDomains map[string]bool
	httpClient       JSFinderHTTPClient
	urlPattern       *regexp.Regexp
	maxJSFiles       int // 最大下载JS文件数量（防止无限递归）
}

// JSFinderHTTPClient HTTP客户端接口
type JSFinderHTTPClient interface {
	Get(url string) (string, error)
}

// NewJSFinderCompleteProcessor 创建完整的JSFinder处理器
func NewJSFinderCompleteProcessor(targetURL string, httpClient JSFinderHTTPClient, blacklistDomains []string) (*JSFinderCompleteProcessor, error) {
	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}

	targetHost := parsedURL.Hostname()
	baseDomain := extractBaseDomain(targetHost)

	blacklist := make(map[string]bool)
	for _, domain := range blacklistDomains {
		blacklist[strings.ToLower(domain)] = true
	}

	// JSFinder的正则表达式
	urlPatternRaw := `(?:"|')` +
		`(` +
		`(?:(?:[a-zA-Z]{1,10}://|//)[^"'/]{1,}\.[a-zA-Z]{2,}[^"']*)` +
		`|` +
		`(?:(?:/|\.\./|\./)` +
		`[^"'><,;| *()(%%$^/\\\[\]]` +
		`[^"'><,;|()]*)` +
		`|` +
		`(?:[a-zA-Z0-9_\-/]{1,}/` +
		`[a-zA-Z0-9_\-/]{1,}` +
		`\.(?:[a-zA-Z]{1,4}|action)` +
		`(?:[\?|/][^"|']*|))` +
		`|` +
		`(?:[a-zA-Z0-9_\-]{1,}` +
		`\.(?:php|asp|aspx|jsp|json|action|html|js|txt|xml)` +
		`(?:\?[^"|']*|))` +
		`)` +
		`(?:"|')`

	return &JSFinderCompleteProcessor{
		targetURL:        parsedURL,
		targetHost:       targetHost,
		baseDomain:       baseDomain,
		blacklistDomains: blacklist,
		httpClient:       httpClient,
		urlPattern:       regexp.MustCompile(urlPatternRaw),
		maxJSFiles:       50, // 默认最多下载50个JS文件
	}, nil
}

// ProcessHTML 处理HTML页面，提取所有路径（完整JSFinder流程）
// 参考 JSFinder.py 的 find_by_url 函数
func (p *JSFinderCompleteProcessor) ProcessHTML(htmlContent string) []string {
	allPaths := make(map[string]bool)

	// 1. 解析HTML
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(htmlContent))
	if err != nil {
		return []string{}
	}

	// 2. 🔥 提取所有<script>标签（参考 JSFinder.py 第113-123行）
	scriptArray := make(map[string]string) // script URL -> script content
	inlineScripts := ""

	doc.Find("script").Each(func(i int, sel *goquery.Selection) {
		if src, exists := sel.Attr("src"); exists && src != "" {
			// 外部JS文件
			scriptURL := p.processURL(src)
			if scriptURL != "" && p.isValidScriptURL(scriptURL) {
				// 🔥 下载JS文件内容（参考 JSFinder.py 第121-122行）
				if len(scriptArray) < p.maxJSFiles {
					if p.httpClient != nil {
						jsContent, err := p.httpClient.Get(scriptURL)
						if err == nil && jsContent != "" {
							scriptArray[scriptURL] = jsContent
							fmt.Printf("📥 下载JS文件: %s (%d bytes)\n", scriptURL, len(jsContent))
						}
					}
				}
			}
		} else {
			// 内联JS
			jsCode := sel.Text()
			if len(strings.TrimSpace(jsCode)) > 0 {
				inlineScripts += jsCode + "\n"
			}
		}
	})

	// 将内联JS也加入处理队列
	if inlineScripts != "" {
		scriptArray[p.targetURL.String()] = inlineScripts
	}

	// 3. 🔥 从每个JS文件内容中提取路径（参考 JSFinder.py 第125-130行）
	fmt.Printf("🔍 开始从 %d 个JS文件中提取路径...\n", len(scriptArray))

	for scriptURL, scriptContent := range scriptArray {
		// 从JS内容中提取路径
		extractedPaths := p.extractPathsFromJS(scriptContent)

		fmt.Printf("  📄 %s: 提取到 %d 个路径\n", scriptURL, len(extractedPaths))

		// 将相对路径转换为绝对URL（参考 JSFinder.py 第130行）
		for _, path := range extractedPaths {
			// 使用scriptURL作为base URL进行转换
			absoluteURL := p.processURLWithBase(scriptURL, path)
			if absoluteURL != "" && p.isValidPath(absoluteURL) {
				allPaths[absoluteURL] = true
			}
		}
	}

	// 4. 🔥 提取Webpack chunks
	for _, scriptContent := range scriptArray {
		chunks := p.extractWebpackChunks(scriptContent)
		for _, chunk := range chunks {
			allPaths[chunk] = true
		}
	}

	// 转换为切片
	result := make([]string, 0, len(allPaths))
	for path := range allPaths {
		result = append(result, path)
	}

	fmt.Printf("✅ 总共提取到 %d 个唯一路径\n", len(result))
	return result
}

// extractPathsFromJS 从JS内容中提取路径（参考 JSFinder.py 的 extract_URL 函数）
func (p *JSFinderCompleteProcessor) extractPathsFromJS(jsContent string) []string {
	paths := []string{}

	matches := p.urlPattern.FindAllStringSubmatch(jsContent, -1)
	for _, match := range matches {
		if len(match) < 2 {
			continue
		}

		rawPath := strings.TrimSpace(match[1])
		if rawPath != "" {
			paths = append(paths, rawPath)
		}
	}

	return paths
}

// processURLWithBase 使用指定的base URL处理相对路径
func (p *JSFinderCompleteProcessor) processURLWithBase(baseURLStr, relativePath string) string {
	// 黑名单关键词
	blackKeywords := []string{"javascript:", "data:", "about:", "mailto:", "tel:", "sms:"}
	for _, keyword := range blackKeywords {
		if strings.HasPrefix(strings.ToLower(relativePath), keyword) {
			return ""
		}
	}

	// 解析base URL
	baseURL, err := url.Parse(baseURLStr)
	if err != nil {
		return p.processURL(relativePath)
	}

	scheme := baseURL.Scheme
	host := baseURL.Host

	// 情况1: //example.com/path
	if strings.HasPrefix(relativePath, "//") {
		return scheme + ":" + relativePath
	}

	// 情况2: http:// 或 https://
	if strings.HasPrefix(relativePath, "http://") || strings.HasPrefix(relativePath, "https://") {
		return relativePath
	}

	// 情况3: 绝对路径 /path
	if strings.HasPrefix(relativePath, "/") {
		return scheme + "://" + host + relativePath
	}

	// 情况4: ../path
	if strings.HasPrefix(relativePath, "../") {
		return scheme + "://" + host + strings.TrimPrefix(relativePath, "..")
	}

	// 情况5: ./path
	if strings.HasPrefix(relativePath, "./") {
		return scheme + "://" + host + strings.TrimPrefix(relativePath, ".")
	}

	// 情况6: 相对路径 path
	return scheme + "://" + host + "/" + relativePath
}

// processURL 处理相对URL（使用目标URL作为base）
func (p *JSFinderCompleteProcessor) processURL(relativePath string) string {
	return p.processURLWithBase(p.targetURL.String(), relativePath)
}

// isValidScriptURL 验证JS文件URL是否有效
func (p *JSFinderCompleteProcessor) isValidScriptURL(scriptURL string) bool {
	if scriptURL == "" {
		return false
	}

	// 只下载第一方域名的JS
	parsedURL, err := url.Parse(scriptURL)
	if err != nil {
		return false
	}

	host := strings.ToLower(parsedURL.Hostname())
	if host == "" {
		return true
	}

	// 黑名单过滤
	if p.blacklistDomains[host] {
		return false
	}

	// 只下载第一方域名的JS
	return p.isFirstPartyHost(host)
}

// isValidPath 验证路径是否有效
func (p *JSFinderCompleteProcessor) isValidPath(path string) bool {
	if path == "" {
		return false
	}

	parsedURL, err := url.Parse(path)
	if err != nil {
		return false
	}

	if parsedURL.Host != "" {
		host := strings.ToLower(parsedURL.Hostname())

		if p.blacklistDomains[host] {
			return false
		}

		if !p.isFirstPartyHost(host) {
			return false
		}
	}

	// 过滤明显的静态资源
	if p.isIrrelevantStaticResource(path) {
		return false
	}

	return true
}

// isFirstPartyHost 判断是否为第一方域名（参考 JSFinder.py 第132-144行）
func (p *JSFinderCompleteProcessor) isFirstPartyHost(host string) bool {
	host = strings.ToLower(host)

	if host == "" {
		return true
	}

	if host == p.targetHost {
		return true
	}

	if p.baseDomain != "" {
		if strings.Contains(host, p.baseDomain) {
			return true
		}
	}

	return false
}

// isIrrelevantStaticResource 判断是否为无关的静态资源
func (p *JSFinderCompleteProcessor) isIrrelevantStaticResource(path string) bool {
	irrelevantExts := []string{
		".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
		".css", ".map", ".eot", ".ttf", ".woff", ".woff2",
		".mp3", ".mp4", ".avi", ".mov", ".flv", ".wmv",
		".pdf", ".zip", ".rar", ".7z", ".tar", ".gz",
		".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
	}

	lowerPath := strings.ToLower(path)
	for _, ext := range irrelevantExts {
		if strings.HasSuffix(lowerPath, ext) {
			return true
		}
	}

	return false
}

// extractWebpackChunks 提取Webpack chunks（复用之前的实现）
func (p *JSFinderCompleteProcessor) extractWebpackChunks(jsContent string) []string {
	chunks := []string{}

	// 模式1: n.src=d.p+"static/js/"+e+"."+{0:"hash1"}[e]+".js"
	chunkPattern1 := regexp.MustCompile(`\.src\s*=\s*[^+]+\+\s*["']([^"']+)["']\s*\+[^+]+\+\s*["']\.["']\s*\+\s*\{([^}]+)\}\[[^\]]+\]\s*\+\s*["']\.js["']`)
	matches := chunkPattern1.FindAllStringSubmatch(jsContent, -1)

	for _, match := range matches {
		if len(match) < 3 {
			continue
		}

		basePath := match[1]
		chunkMap := match[2]

		entryPattern := regexp.MustCompile(`(\d+)\s*:\s*["']([a-f0-9]+)["']`)
		entries := entryPattern.FindAllStringSubmatch(chunkMap, -1)

		for _, entry := range entries {
			if len(entry) < 3 {
				continue
			}

			chunkID := entry[1]
			chunkHash := entry[2]
			chunkPath := basePath + chunkID + "." + chunkHash + ".js"

			absoluteURL := p.processURL(chunkPath)
			if absoluteURL != "" {
				chunks = append(chunks, absoluteURL)
			}
		}
	}

	// 模式2: 标准Webpack
	chunkPattern2 := regexp.MustCompile(`[A-Za-z_$][\w$]*\.u\s*=\s*function\([^)]+\)\s*\{[\s\S]*?return\s*["']([^"']+)["'][\s\S]*?\{([^}]+)\}`)
	matches = chunkPattern2.FindAllStringSubmatch(jsContent, -1)

	for _, match := range matches {
		if len(match) < 3 {
			continue
		}

		basePath := match[1]
		chunkIDs := match[2]

		entryPattern := regexp.MustCompile(`(\d+)\s*:\s*["']([a-f0-9]{8,16})["']`)
		entries := entryPattern.FindAllStringSubmatch(chunkIDs, -1)

		for _, entry := range entries {
			if len(entry) < 3 {
				continue
			}

			chunkKey := entry[1]
			chunkHash := entry[2]
			chunkPath := basePath + chunkKey + "." + chunkHash + ".js"

			absoluteURL := p.processURL(chunkPath)
			if absoluteURL != "" {
				chunks = append(chunks, absoluteURL)
			}
		}
	}

	return chunks
}

// ExtractSubdomains 提取子域名（参考 JSFinder.py 的 find_subdomain 函数）
func (p *JSFinderCompleteProcessor) ExtractSubdomains(urls []string) []string {
	subdomainMap := make(map[string]bool)

	for _, urlStr := range urls {
		parsedURL, err := url.Parse(urlStr)
		if err != nil {
			continue
		}

		subdomain := parsedURL.Hostname()
		if subdomain == "" {
			continue
		}

		if p.baseDomain != "" && strings.Contains(subdomain, p.baseDomain) {
			subdomainMap[subdomain] = true
		}
	}

	result := make([]string, 0, len(subdomainMap))
	for subdomain := range subdomainMap {
		result = append(result, subdomain)
	}

	return result
}
