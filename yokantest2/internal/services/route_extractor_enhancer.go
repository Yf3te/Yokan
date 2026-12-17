package services

import (
	"net/url"
	"regexp"
	"strings"
)

// RouteExtractorEnhancer 增强路由提取能力
// 参考Packer-InfoFinder的JsFinderModule.extract_paths方法
type RouteExtractorEnhancer struct {
	targetURL        *url.URL
	targetHost       string
	baseDomain       string
	blacklistDomains map[string]bool
}

// NewRouteExtractorEnhancer 创建路由提取增强器
func NewRouteExtractorEnhancer(targetURL string, blacklistDomains []string) (*RouteExtractorEnhancer, error) {
	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}

	// 提取主机名（去掉端口）
	targetHost := parsedURL.Hostname()

	// 提取基础域名（如 api.example.com -> example.com）
	baseDomain := extractBaseDomain(targetHost)

	// 构建黑名单映射
	blacklist := make(map[string]bool)
	for _, domain := range blacklistDomains {
		blacklist[strings.ToLower(domain)] = true
	}

	return &RouteExtractorEnhancer{
		targetURL:        parsedURL,
		targetHost:       targetHost,
		baseDomain:       baseDomain,
		blacklistDomains: blacklist,
	}, nil
}

// ExtractRoutes 从JS内容中提取路由
func (e *RouteExtractorEnhancer) ExtractRoutes(jsContent string) []string {
	routes := make(map[string]bool)

	// 5种路由提取模式
	patterns := []struct {
		name    string
		pattern *regexp.Regexp
	}{
		{
			name:    "absolute_path",
			pattern: regexp.MustCompile(`['"](?:/|https?://)[^\s'"]+['"]`),
		},
		{
			name:    "api_fields",
			pattern: regexp.MustCompile(`(?i)(?:src|href|url|api|endpoint|baseUrl|baseURL|apiUrl|apiURL|requestUrl|serverUrl)\s*[:=]\s*['"]([^'"]+)['"]`),
		},
		{
			name:    "path_fields",
			pattern: regexp.MustCompile(`(?i)(?:path|route|uri|URI|pathname)\s*[:=]\s*['"]([^'"]+)['"]`),
		},
		{
			name:    "fetch_axios",
			pattern: regexp.MustCompile(`(?:fetch|axios\.(?:get|post|put|delete|patch)|\.ajax)\s*\(\s*['"]([^'"]+)['"]`),
		},
		{
			name:    "window_location",
			pattern: regexp.MustCompile(`window\.location\.(?:href|pathname)\s*=\s*['"]([^'"]+)['"]`),
		},
	}

	for _, p := range patterns {
		matches := p.pattern.FindAllStringSubmatch(jsContent, -1)
		for _, match := range matches {
			var path string
			if len(match) >= 2 {
				path = match[1]
			} else if len(match) >= 1 {
				path = strings.Trim(match[0], `'"`)
			} else {
				continue
			}

			// 过滤和验证路径
			if e.isValidRoute(path) {
				routes[path] = true
			}
		}
	}

	// 转换为切片
	result := make([]string, 0, len(routes))
	for route := range routes {
		result = append(result, route)
	}

	return result
}

// isValidRoute 验证路由是否有效
func (e *RouteExtractorEnhancer) isValidRoute(path string) bool {
	// 必须以/或http://或https://开头
	if !strings.HasPrefix(path, "/") &&
		!strings.HasPrefix(path, "http://") &&
		!strings.HasPrefix(path, "https://") {
		return false
	}

	// 过滤静态资源
	if e.isStaticResource(path) {
		return false
	}

	// 如果是完整URL，进行域名判断
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		parsedURL, err := url.Parse(path)
		if err != nil {
			return false
		}

		host := strings.ToLower(parsedURL.Hostname())

		// 黑名单过滤
		if e.blacklistDomains[host] {
			return false
		}

		// 只保留第一方域名
		if !e.isFirstPartyHost(host) {
			return false
		}
	}

	return true
}

// isStaticResource 判断是否为静态资源
func (e *RouteExtractorEnhancer) isStaticResource(path string) bool {
	// 静态资源后缀列表
	staticExts := []string{
		".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
		".map", ".eot", ".ttf", ".woff", ".woff2", ".mp3", ".mp4",
		".avi", ".mov", ".pdf", ".zip", ".rar", ".7z", ".tar", ".gz",
		".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".vue",
	}

	lowerPath := strings.ToLower(path)
	for _, ext := range staticExts {
		if strings.HasSuffix(lowerPath, ext) {
			return true
		}
	}

	return false
}

// isFirstPartyHost 判断是否为第一方域名
func (e *RouteExtractorEnhancer) isFirstPartyHost(host string) bool {
	host = strings.ToLower(host)

	// 完全匹配
	if host == e.targetHost {
		return true
	}

	// 子域名匹配（如 api.example.com 匹配 example.com）
	if e.baseDomain != "" {
		if host == e.baseDomain || strings.HasSuffix(host, "."+e.baseDomain) {
			return true
		}
	}

	return false
}

// ExtractLastSegments 提取路径最后一段作为词表
// 参考Packer-InfoFinder的extract_last_segments方法
func (e *RouteExtractorEnhancer) ExtractLastSegments(paths []string) []string {
	tokens := make(map[string]bool)

	for _, path := range paths {
		// 如果是完整URL，只取路径部分
		if strings.Contains(path, "://") {
			parsedURL, err := url.Parse(path)
			if err != nil {
				continue
			}
			path = parsedURL.Path
		}

		// 去掉查询串和fragment
		if idx := strings.Index(path, "?"); idx != -1 {
			path = path[:idx]
		}
		if idx := strings.Index(path, "#"); idx != -1 {
			path = path[:idx]
		}

		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}

		// 分段
		segments := strings.Split(strings.Trim(path, "/"), "/")
		if len(segments) == 0 {
			continue
		}

		// 取最后一段
		candidate := strings.TrimSpace(segments[len(segments)-1])
		if candidate == "" {
			continue
		}

		// 判断是否像正常API接口名
		if e.isReasonableAPISegment(candidate) {
			tokens[candidate] = true
		}
	}

	// 转换为切片
	result := make([]string, 0, len(tokens))
	for token := range tokens {
		result = append(result, token)
	}

	return result
}

// isReasonableAPISegment 判断是否像正常API接口名
func (e *RouteExtractorEnhancer) isReasonableAPISegment(segment string) bool {
	// 排除静态资源后缀
	staticExts := []string{
		".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg",
		".ico", ".map", ".eot", ".ttf", ".woff", ".woff2", ".mp3", ".mp4",
		".avi", ".mov", ".pdf", ".zip", ".rar", ".7z", ".tar", ".gz",
		".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".vue",
	}

	lowerSegment := strings.ToLower(segment)
	for _, ext := range staticExts {
		if strings.HasSuffix(lowerSegment, ext) {
			return false
		}
	}

	// 含点通常是文件
	if strings.Contains(segment, ".") {
		return false
	}

	// 过长或过短
	if len(segment) > 48 || len(segment) < 2 {
		return false
	}

	// 纯数字（通常是ID）
	if matched, _ := regexp.MatchString(`^\d+$`, segment); matched {
		return false
	}

	// UUID或长哈希
	if matched, _ := regexp.MatchString(`^[a-f0-9]{32,}$`, strings.ToLower(segment)); matched {
		return false
	}

	// 常见的停用词
	stopTokens := []string{"api", "tmp", "tmpl", "tmple", "template", "v1", "v2", "v3"}
	for _, stop := range stopTokens {
		if strings.ToLower(segment) == stop {
			return false
		}
	}

	return true
}

// extractBaseDomain 提取基础域名
// 例如: api.example.com -> example.com
func extractBaseDomain(host string) string {
	parts := strings.Split(host, ".")
	if len(parts) >= 2 {
		return strings.Join(parts[len(parts)-2:], ".")
	}
	return host
}
