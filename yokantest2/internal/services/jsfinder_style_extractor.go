package services

import (
	"net/url"
	"regexp"
	"strings"
)

// JSFinderStyleExtractor JSFinder风格的路径提取器
// 参考 JSFinder.py 的 extract_URL 正则表达式
type JSFinderStyleExtractor struct {
	targetURL        *url.URL
	targetHost       string
	baseDomain       string
	blacklistDomains map[string]bool
	urlPattern       *regexp.Regexp
}

// NewJSFinderStyleExtractor 创建JSFinder风格提取器
func NewJSFinderStyleExtractor(targetURL string, blacklistDomains []string) (*JSFinderStyleExtractor, error) {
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

	// 🔥 JSFinder.py 的完整正则表达式（Go版本）
	// 参考 JSFinder.py 第24-46行
	urlPatternRaw := `(?:"|')` + // 开始引号
		`(` +
		// 模式1: 完整URL (http://example.com/path 或 //example.com/path)
		`(?:(?:[a-zA-Z]{1,10}://|//)[^"'/]{1,}\.[a-zA-Z]{2,}[^"']*)` +
		`|` +
		// 模式2: 相对路径 (/path, ../path, ./path)
		`(?:(?:/|\.\./|\./)` + // 以 /, ../, ./ 开头
		`[^"'><,;| *()(%%$^/\\\[\]]` + // 下一个字符不能是这些
		`[^"'><,;|()]*)` + // 后续字符不能是这些
		`|` +
		// 模式3: 带扩展名的相对路径 (api/user.json, admin/config.php)
		`(?:[a-zA-Z0-9_\-/]{1,}/` + // 路径前缀
		`[a-zA-Z0-9_\-/]{1,}` + // 资源名
		`\.(?:[a-zA-Z]{1,4}|action)` + // 扩展名（1-4字符或action）
		`(?:[\?|/][^"|']*|))` + // 可选的查询参数或路径
		`|` +
		// 模式4: 带扩展名的文件名 (config.php, api.json)
		`(?:[a-zA-Z0-9_\-]{1,}` + // 文件名
		`\.(?:php|asp|aspx|jsp|json|action|html|js|txt|xml)` + // 扩展名
		`(?:\?[^"|']*|))` + // 可选的查询参数
		`)` +
		`(?:"|')` // 结束引号

	return &JSFinderStyleExtractor{
		targetURL:        parsedURL,
		targetHost:       targetHost,
		baseDomain:       baseDomain,
		blacklistDomains: blacklist,
		urlPattern:       regexp.MustCompile(urlPatternRaw),
	}, nil
}

// ExtractPaths 从JS内容中提取所有路径（JSFinder风格）
func (e *JSFinderStyleExtractor) ExtractPaths(jsContent string) []string {
	pathsMap := make(map[string]bool)

	// 1. 使用JSFinder的正则表达式提取
	matches := e.urlPattern.FindAllStringSubmatch(jsContent, -1)
	for _, match := range matches {
		if len(match) < 2 {
			continue
		}

		rawPath := strings.TrimSpace(match[1])
		if rawPath == "" {
			continue
		}

		// 处理相对URL，转换为绝对URL
		processedPath := e.processURL(rawPath)
		if processedPath == "" {
			continue
		}

		// 验证路径
		if e.isValidPath(processedPath) {
			pathsMap[processedPath] = true
		}
	}

	// 2. 🔥 提取Webpack/Vue动态chunk映射
	webpackChunks := e.extractWebpackChunks(jsContent)
	for _, chunk := range webpackChunks {
		pathsMap[chunk] = true
	}

	// 转换为切片
	result := make([]string, 0, len(pathsMap))
	for path := range pathsMap {
		result = append(result, path)
	}

	return result
}

// processURL 处理相对URL（参考 JSFinder.py 的 process_url 函数）
func (e *JSFinderStyleExtractor) processURL(reURL string) string {
	// 黑名单关键词
	blackKeywords := []string{"javascript:", "data:", "about:", "mailto:", "tel:", "sms:"}
	for _, keyword := range blackKeywords {
		if strings.HasPrefix(strings.ToLower(reURL), keyword) {
			return ""
		}
	}

	scheme := e.targetURL.Scheme
	host := e.targetURL.Host

	// 情况1: //example.com/path -> http://example.com/path
	if strings.HasPrefix(reURL, "//") {
		return scheme + ":" + reURL
	}

	// 情况2: http://... 或 https://... -> 直接返回
	if strings.HasPrefix(reURL, "http://") || strings.HasPrefix(reURL, "https://") {
		return reURL
	}

	// 情况3: 相对路径
	// 3.1: /path -> http://example.com/path
	if strings.HasPrefix(reURL, "/") {
		return scheme + "://" + host + reURL
	}

	// 3.2: ../path -> http://example.com/path (简化处理，去掉../)
	if strings.HasPrefix(reURL, "../") {
		return scheme + "://" + host + strings.TrimPrefix(reURL, "..")
	}

	// 3.3: ./path -> http://example.com/path
	if strings.HasPrefix(reURL, "./") {
		return scheme + "://" + host + strings.TrimPrefix(reURL, ".")
	}

	// 3.4: path (无前缀) -> http://example.com/path
	return scheme + "://" + host + "/" + reURL
}

// isValidPath 验证路径是否有效
func (e *JSFinderStyleExtractor) isValidPath(path string) bool {
	if path == "" {
		return false
	}

	// 解析URL
	parsedURL, err := url.Parse(path)
	if err != nil {
		return false
	}

	// 如果有域名，检查是否为第一方域名
	if parsedURL.Host != "" {
		host := strings.ToLower(parsedURL.Hostname())

		// 黑名单过滤
		if e.blacklistDomains[host] {
			return false
		}

		// 只保留第一方域名（参考 JSFinder.py 的 find_by_url 函数）
		if !e.isFirstPartyHost(host) {
			return false
		}
	}

	// 过滤明显的静态资源（但保留API相关的扩展名）
	if e.isIrrelevantStaticResource(path) {
		return false
	}

	return true
}

// isFirstPartyHost 判断是否为第一方域名（参考 JSFinder.py 第132-144行）
func (e *JSFinderStyleExtractor) isFirstPartyHost(host string) bool {
	host = strings.ToLower(host)

	// 空域名（相对路径）
	if host == "" {
		return true
	}

	// 完全匹配
	if host == e.targetHost {
		return true
	}

	// 子域名匹配（如 api.example.com 匹配 example.com）
	if e.baseDomain != "" {
		// 检查主域名是否在host中
		if strings.Contains(host, e.baseDomain) {
			return true
		}
	}

	return false
}

// isIrrelevantStaticResource 判断是否为无关的静态资源
// 注意：保留 .json, .xml, .txt, .php, .jsp, .asp, .aspx 等可能包含敏感信息的文件
func (e *JSFinderStyleExtractor) isIrrelevantStaticResource(path string) bool {
	// 只过滤明确的媒体/样式资源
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

// ExtractSubdomains 提取子域名（参考 JSFinder.py 的 find_subdomain 函数）
func (e *JSFinderStyleExtractor) ExtractSubdomains(urls []string) []string {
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

		// 检查是否包含主域名
		if e.baseDomain != "" && strings.Contains(subdomain, e.baseDomain) {
			subdomainMap[subdomain] = true
		}
	}

	// 转换为切片
	result := make([]string, 0, len(subdomainMap))
	for subdomain := range subdomainMap {
		result = append(result, subdomain)
	}

	return result
}

// extractWebpackChunks 提取Webpack/Vue动态chunk映射
// 支持格式: n.src=d.p+"static/js/"+e+"."+{0:"hash1",1:"hash2"}[e]+".js"
func (e *JSFinderStyleExtractor) extractWebpackChunks(jsContent string) []string {
	chunks := []string{}

	// 模式1: Webpack chunk映射（你的例子）
	// n.src=d.p+"static/js/"+e+"."+{0:"94f57f7fe02768ec4d2c",1:"d50d9f0ca77f6d3fef1a"}[e]+".js"
	chunkPattern1 := regexp.MustCompile(`\.src\s*=\s*[^+]+\+\s*["']([^"']+)["']\s*\+[^+]+\+\s*["']\.["']\s*\+\s*\{([^}]+)\}\[[^\]]+\]\s*\+\s*["']\.js["']`)
	matches := chunkPattern1.FindAllStringSubmatch(jsContent, -1)

	for _, match := range matches {
		if len(match) < 3 {
			continue
		}

		basePath := match[1] // "static/js/"
		chunkMap := match[2] // 0:"hash1",1:"hash2",...

		// 提取所有 key:"hash" 对
		entryPattern := regexp.MustCompile(`(\d+)\s*:\s*["']([a-f0-9]+)["']`)
		entries := entryPattern.FindAllStringSubmatch(chunkMap, -1)

		for _, entry := range entries {
			if len(entry) < 3 {
				continue
			}

			chunkID := entry[1]
			chunkHash := entry[2]

			// 构造完整路径: static/js/0.94f57f7fe02768ec4d2c.js
			chunkPath := basePath + chunkID + "." + chunkHash + ".js"

			// 转换为绝对URL
			absoluteURL := e.processURL(chunkPath)
			if absoluteURL != "" {
				chunks = append(chunks, absoluteURL)
			}
		}
	}

	// 模式2: 标准Webpack chunk映射
	// l.u = function(e) { return "js/" + e + "." + {123: "abc123"}[e] + ".js" }
	chunkPattern2 := regexp.MustCompile(`[A-Za-z_$][\w$]*\.u\s*=\s*function\([^)]+\)\s*\{[\s\S]*?return\s*["']([^"']+)["'][\s\S]*?\{([^}]+)\}`)
	matches = chunkPattern2.FindAllStringSubmatch(jsContent, -1)

	for _, match := range matches {
		if len(match) < 3 {
			continue
		}

		basePath := match[1]
		chunkIDs := match[2]

		// 支持命名型键和数字键
		namedEntryPattern := regexp.MustCompile(`["']?([A-Za-z0-9_/\-]+)["']?\s*:\s*["']([a-f0-9]{8,16})["']`)
		namedEntries := namedEntryPattern.FindAllStringSubmatch(chunkIDs, -1)

		numEntryPattern := regexp.MustCompile(`(\d+)\s*:\s*["']([a-f0-9]{8,16})["']`)
		numEntries := numEntryPattern.FindAllStringSubmatch(chunkIDs, -1)

		entries := namedEntries
		if len(entries) == 0 {
			entries = numEntries
		}

		for _, entry := range entries {
			if len(entry) < 3 {
				continue
			}

			chunkKey := entry[1]
			chunkHash := entry[2]

			chunkPath := basePath + chunkKey + "." + chunkHash + ".js"
			absoluteURL := e.processURL(chunkPath)
			if absoluteURL != "" {
				chunks = append(chunks, absoluteURL)
			}
		}
	}

	// 模式3: Vue CLI chunk映射
	// {0:"chunk-vendors",1:"chunk-common"}
	vueChunkPattern := regexp.MustCompile(`\{([^}]*\d+\s*:\s*["'][^"']+["'][^}]*)\}`)
	matches = vueChunkPattern.FindAllStringSubmatch(jsContent, -1)

	for _, match := range matches {
		if len(match) < 2 {
			continue
		}

		chunkMap := match[1]
		entryPattern := regexp.MustCompile(`(\d+)\s*:\s*["']([^"']+)["']`)
		entries := entryPattern.FindAllStringSubmatch(chunkMap, -1)

		for _, entry := range entries {
			if len(entry) < 3 {
				continue
			}

			chunkName := entry[2]

			// 常见的Vue chunk路径模式
			possiblePaths := []string{
				"js/" + chunkName + ".js",
				"static/js/" + chunkName + ".js",
				chunkName + ".js",
			}

			for _, path := range possiblePaths {
				absoluteURL := e.processURL(path)
				if absoluteURL != "" {
					chunks = append(chunks, absoluteURL)
				}
			}
		}
	}

	return chunks
}
