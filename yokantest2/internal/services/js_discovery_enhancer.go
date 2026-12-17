package services

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/PuerkitoBio/goquery"
)

// JSDiscoveryEnhancer 增强JS文件发现能力
// 参考Packer-InfoFinder的多层次JS发现机制
type JSDiscoveryEnhancer struct {
	baseURL    *url.URL
	maxDepth   int // Iframe递归最大深度
	httpClient HTTPClient
}

// HTTPClient 定义HTTP客户端接口（用于依赖注入）
type HTTPClient interface {
	Get(url string) (string, error)
}

// NewJSDiscoveryEnhancer 创建JS发现增强器
func NewJSDiscoveryEnhancer(baseURL string, httpClient HTTPClient) (*JSDiscoveryEnhancer, error) {
	parsedURL, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}

	return &JSDiscoveryEnhancer{
		baseURL:    parsedURL,
		maxDepth:   3, // 默认最大深度3层
		httpClient: httpClient,
	}, nil
}

// DiscoverJSFiles 从HTML中发现所有JS文件（多层次）
func (e *JSDiscoveryEnhancer) DiscoverJSFiles(htmlContent string) []string {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(htmlContent))
	if err != nil {
		return []string{}
	}

	allPaths := make(map[string]bool)

	// 1. 提取外部JS文件（<script src> 和 <link href>）
	externalJS := e.extractExternalJS(doc)
	for _, path := range externalJS {
		allPaths[path] = true
	}

	// 2. 提取内联JS代码并分析
	inlineJS := e.extractInlineJS(doc)
	for _, jsCode := range inlineJS {
		// 从内联JS中提取Webpack chunk映射
		chunks := e.extractWebpackChunks(jsCode)
		for _, chunk := range chunks {
			allPaths[chunk] = true
		}

		// 从内联JS中提取动态加载的URL
		dynamicURLs := e.extractDynamicLoadPatterns(jsCode)
		for _, dynURL := range dynamicURLs {
			allPaths[dynURL] = true
		}
	}

	// 3. 提取Iframe并递归解析
	iframes := e.extractIframes(doc)
	for _, iframeURL := range iframes {
		iframePaths := e.parseIframeRecursive(iframeURL, 0)
		for _, path := range iframePaths {
			allPaths[path] = true
		}
	}

	// 转换为切片
	result := make([]string, 0, len(allPaths))
	for path := range allPaths {
		result = append(result, path)
	}

	return result
}

// extractExternalJS 提取外部JS文件（<script src> 和 <link href>）
func (e *JSDiscoveryEnhancer) extractExternalJS(doc *goquery.Document) []string {
	paths := []string{}

	// 提取 <script src="...">
	doc.Find("script[src]").Each(func(i int, sel *goquery.Selection) {
		if src, exists := sel.Attr("src"); exists {
			paths = append(paths, src)
		}
	})

	// 提取 <link href="*.js">
	doc.Find("link[href]").Each(func(i int, sel *goquery.Selection) {
		if href, exists := sel.Attr("href"); exists {
			if strings.HasSuffix(strings.ToLower(href), ".js") {
				paths = append(paths, href)
			}
		}
	})

	return paths
}

// extractInlineJS 提取内联JS代码（<script>内联代码</script>）
func (e *JSDiscoveryEnhancer) extractInlineJS(doc *goquery.Document) []string {
	inlineScripts := []string{}

	doc.Find("script").Each(func(i int, sel *goquery.Selection) {
		// 如果没有src属性，说明是内联代码
		if _, exists := sel.Attr("src"); !exists {
			jsCode := sel.Text()
			if len(strings.TrimSpace(jsCode)) > 0 {
				inlineScripts = append(inlineScripts, jsCode)
			}
		}
	})

	return inlineScripts
}

// extractWebpackChunks 从内联JS中提取Webpack chunk映射
// 参考Packer-InfoFinder的_extract_webpack_chunks_from_inline方法
func (e *JSDiscoveryEnhancer) extractWebpackChunks(jsContent string) []string {
	chunks := []string{}

	// 匹配Webpack chunk映射模式
	// 例如: l.u = function(e) { return "js/" + e + "." + {123: "abc123", 456: "def456"}[e] + ".js" }
	chunkMapPattern := regexp.MustCompile(`[A-Za-z_$][\w$]*\.u\s*=\s*function\([^)]+\)\s*\{[\s\S]*?return\s*["']([^"']+)["'][\s\S]*?\{([^}]+)\}`)
	matches := chunkMapPattern.FindAllStringSubmatch(jsContent, -1)

	for _, match := range matches {
		if len(match) < 3 {
			continue
		}

		basePath := match[1] // 例如: "js/"
		chunkIDs := match[2] // 例如: "123: 'abc123', 456: 'def456'"

		// 提取chunk ID和hash的映射
		// 支持命名型键（如 src_views_xxx）和数字键
		namedEntryPattern := regexp.MustCompile(`["']?([A-Za-z0-9_/\-]+)["']?\s*:\s*["']([a-f0-9]{8,16})["']`)
		namedEntries := namedEntryPattern.FindAllStringSubmatch(chunkIDs, -1)

		numEntryPattern := regexp.MustCompile(`(\d+)\s*:\s*["']([a-f0-9]{8,16})["']`)
		numEntries := numEntryPattern.FindAllStringSubmatch(chunkIDs, -1)

		// 优先使用命名型，否则使用数字型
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

			// 构造完整的chunk路径: js/123.abc123.js
			chunkFilename := basePath + chunkKey + "." + chunkHash + ".js"
			chunks = append(chunks, chunkFilename)
		}
	}

	return chunks
}

// extractDynamicLoadPatterns 从JS代码中提取动态加载的URL
// 参考Packer-InfoFinder的InlinePatternParser
func (e *JSDiscoveryEnhancer) extractDynamicLoadPatterns(jsContent string) []string {
	urls := []string{}

	// 模式1: .src = 'url'
	srcAssignPattern := regexp.MustCompile(`\.src\s*=\s*["']([^"']+)["']`)
	matches := srcAssignPattern.FindAllStringSubmatch(jsContent, -1)
	for _, match := range matches {
		if len(match) >= 2 {
			url := match[1]
			if e.isValidURL(url) {
				urls = append(urls, url)
			}
		}
	}

	// 模式2: setAttribute('src', 'url')
	setAttrPattern := regexp.MustCompile(`\.setAttribute\s*\(\s*["']src["']\s*,\s*["']([^"']+)["']`)
	matches = setAttrPattern.FindAllStringSubmatch(jsContent, -1)
	for _, match := range matches {
		if len(match) >= 2 {
			url := match[1]
			if e.isValidURL(url) {
				urls = append(urls, url)
			}
		}
	}

	// 模式3: iframe.src = 'url'
	iframeSrcPattern := regexp.MustCompile(`(?:iframe|frame)(?:\w*)\.src\s*=\s*["']([^"']+)["']`)
	matches = iframeSrcPattern.FindAllStringSubmatch(jsContent, -1)
	for _, match := range matches {
		if len(match) >= 2 {
			url := match[1]
			if e.isValidURL(url) {
				urls = append(urls, url)
			}
		}
	}

	// 模式4: 字符串拼接（简化处理，只提取静态部分）
	// 例如: .src = '/js/' + name + '.js'
	// 提取静态部分: /js/ 和 .js
	concatPattern := regexp.MustCompile(`\.src\s*=\s*([^;]+);`)
	matches = concatPattern.FindAllStringSubmatch(jsContent, -1)
	for _, match := range matches {
		if len(match) >= 2 {
			assignment := match[1]
			// 检查是否包含拼接符号
			if strings.Contains(assignment, "+") {
				// 提取字符串字面量
				literalPattern := regexp.MustCompile(`["']([^"']+)["']`)
				literals := literalPattern.FindAllStringSubmatch(assignment, -1)

				// 尝试重构URL
				reconstructed := e.reconstructURL(literals)
				if reconstructed != "" && e.isValidURL(reconstructed) {
					urls = append(urls, reconstructed)
				}
			}
		}
	}

	return urls
}

// reconstructURL 从字符串字面量重构URL
func (e *JSDiscoveryEnhancer) reconstructURL(literals [][]string) string {
	if len(literals) == 0 {
		return ""
	}

	// 如果只有一个字面量且看起来像URL，直接返回
	if len(literals) == 1 && len(literals[0]) >= 2 {
		part := literals[0][1]
		if strings.HasSuffix(part, ".js") || strings.HasPrefix(part, "/") {
			return part
		}
		return ""
	}

	// 尝试拼接多个部分
	var result strings.Builder
	for _, literal := range literals {
		if len(literal) >= 2 {
			part := literal[1]
			// 跳过空部分
			if part == "" {
				continue
			}
			// 处理路径分隔符
			if result.Len() > 0 && !strings.HasSuffix(result.String(), "/") && !strings.HasPrefix(part, "/") {
				result.WriteString("/")
			}
			result.WriteString(part)
		}
	}

	reconstructed := result.String()
	// 只返回看起来像有效URL的结果
	if strings.HasSuffix(reconstructed, ".js") || strings.Contains(reconstructed, "/") {
		return reconstructed
	}

	return ""
}

// isValidURL 检查URL是否有效
func (e *JSDiscoveryEnhancer) isValidURL(urlStr string) bool {
	if urlStr == "" {
		return false
	}

	// 跳过特殊协议
	if strings.HasPrefix(urlStr, "javascript:") ||
		strings.HasPrefix(urlStr, "data:") ||
		strings.HasPrefix(urlStr, "about:") ||
		strings.HasPrefix(urlStr, "#") {
		return false
	}

	// 跳过模板字面量或变量引用
	if strings.Contains(urlStr, "${") || strings.Contains(urlStr, "{{") {
		return false
	}

	return true
}

// extractIframes 提取所有iframe/frame标签的src
func (e *JSDiscoveryEnhancer) extractIframes(doc *goquery.Document) []string {
	iframes := []string{}

	doc.Find("iframe, frame").Each(func(i int, sel *goquery.Selection) {
		if src, exists := sel.Attr("src"); exists && src != "" {
			iframes = append(iframes, src)
		}
	})

	return iframes
}

// parseIframeRecursive 递归解析iframe，提取其中的JS文件
func (e *JSDiscoveryEnhancer) parseIframeRecursive(iframeURL string, depth int) []string {
	// 检查深度限制
	if depth >= e.maxDepth {
		return []string{}
	}

	// 解析iframe URL
	parsedURL, err := url.Parse(iframeURL)
	if err != nil {
		return []string{}
	}

	// 解析为绝对URL
	absoluteURL := e.baseURL.ResolveReference(parsedURL)

	// 获取iframe内容
	if e.httpClient == nil {
		return []string{}
	}

	htmlContent, err := e.httpClient.Get(absoluteURL.String())
	if err != nil {
		return []string{}
	}

	// 解析iframe的HTML
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(htmlContent))
	if err != nil {
		return []string{}
	}

	discoveredJS := []string{}

	// 提取iframe中的JS文件
	externalJS := e.extractExternalJS(doc)
	discoveredJS = append(discoveredJS, externalJS...)

	// 提取iframe中的内联JS
	inlineJS := e.extractInlineJS(doc)
	for _, jsCode := range inlineJS {
		chunks := e.extractWebpackChunks(jsCode)
		discoveredJS = append(discoveredJS, chunks...)

		dynamicURLs := e.extractDynamicLoadPatterns(jsCode)
		discoveredJS = append(discoveredJS, dynamicURLs...)
	}

	// 递归处理嵌套iframe
	nestedIframes := e.extractIframes(doc)
	for _, nestedURL := range nestedIframes {
		nestedJS := e.parseIframeRecursive(nestedURL, depth+1)
		discoveredJS = append(discoveredJS, nestedJS...)
	}

	return discoveredJS
}
