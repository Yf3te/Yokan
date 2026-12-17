package services

import (
	"net/url"
	"regexp"
	"strings"
)

// ===== 预编译正则：JSFinder extract_URL + Packer-InfoFinder 16种模式 =====
var (
	// --- JSFinder 原版4种模式（引号包裹） ---
	// 模式1: 完整URL http://xxx 或 //xxx
	reJSF1 = regexp.MustCompile(`(?:"|'|` + "`" + `)((?:[a-zA-Z]{1,10}://|//)[^"'/]{1,}\.[a-zA-Z]{2,}[^"'` + "`" + `]*)(?:"|'|` + "`" + `)`)
	// 模式2: 相对路径 /path ../path ./path
	reJSF2 = regexp.MustCompile(`(?:"|'|` + "`" + `)((?:/|\.\./|\./)[^"'` + "`" + `<>|*\\]{2,})(?:"|'|` + "`" + `)`)
	// 模式3: 带扩展名的相对端点 api/user.json
	reJSF3 = regexp.MustCompile(`(?:"|'|` + "`" + `)([a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/]{1,}\.(?:[a-zA-Z]{1,4}|action)(?:[?/][^"'` + "`" + `]{0,})?)(?:"|'|` + "`" + `)`)
	// 模式4: 文件名 config.json api.php
	reJSF4 = regexp.MustCompile(`(?:"|'|` + "`" + `)([a-zA-Z0-9_\-]{1,}\.(?:php|asp|aspx|jsp|json|action|html|js|txt|xml|yml|yaml|conf|cfg|ini|env|bak|sql|log)(?:\?[^"'` + "`" + `]{0,})?)(?:"|'|` + "`" + `)`)

	// --- Packer-InfoFinder 扩展模式 ---
	// 模式5: 属性赋值 src="url" href="url" url="url" api="url" endpoint="url"
	rePIF5 = regexp.MustCompile(`(?i)(?:src|href|url|api|endpoint|baseUrl|baseURL|apiUrl|apiURL|requestUrl|serverUrl|action|formaction)\s*[:=]\s*["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `]`)
	// 模式6: 路由/路径属性 path="url" route="url"
	rePIF6 = regexp.MustCompile(`(?i)(?:path|route|uri|URI|pathname)\s*[:=]\s*["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `]`)
	// 模式7: fetch/axios/ajax 调用
	rePIF7 = regexp.MustCompile(`(?:fetch|axios\.(?:get|post|put|delete|patch|request)|\.ajax|\.get|\.post)\s*\(\s*["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `]`)
	// 模式8: window.location 赋值
	rePIF8 = regexp.MustCompile(`(?i)window\.location\.(?:href|pathname)\s*=\s*["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `]`)
	// 模式9: 变量名含url/api/path的赋值
	rePIF9 = regexp.MustCompile(`(?i)\w+(?:_?url|_?api|_?path|_?endpoint|_?uri)\s*[:=]\s*["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `]`)
	// 模式10: HTTP方法 + URL "GET /api/xxx"
	rePIF10 = regexp.MustCompile(`["'` + "`" + `](?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+((?:/|https?://)[^\s"'` + "`" + `]+)["'` + "`" + `]`)
	// 模式11: URL拼接 baseUrl + "/api/xxx"
	rePIF11 = regexp.MustCompile(`(?i)\w*(?:url|api|path|endpoint|uri|base|host|server|prefix|root)\w*\s*\+\s*["'` + "`" + `]([a-zA-Z0-9_\-/.]+)["'` + "`" + `]`)
	// 模式12: 通用路径 "xxx/yyy/zzz"（至少两段）
	rePIF12 = regexp.MustCompile(`["'` + "`" + `]([a-zA-Z0-9_\-/.]{1,}/[a-zA-Z0-9_\-/.]{3,}(?:[?#][^"'` + "`" + `]{0,})?)["'` + "`" + `]`)
)

// 所有路径提取正则（按优先级排列）
var allPathPatterns = []*regexp.Regexp{
	reJSF1, reJSF2, reJSF3, reJSF4,
	rePIF5, rePIF6, rePIF7, rePIF8, rePIF9, rePIF10, rePIF11, rePIF12,
}

// JSContentAnalyzer 统一JS内容分析器
// 完全移植 JSFinder extract_URL + Packer-InfoFinder JsFinderModule.extract_paths
// 替代之前分散在多个文件中的路径提取逻辑
type JSContentAnalyzer struct {
	targetURL  *url.URL
	targetHost string
	baseDomain string
}

// NewJSContentAnalyzer 创建分析器
func NewJSContentAnalyzer(targetURL string) *JSContentAnalyzer {
	parsed, _ := url.Parse(targetURL)
	host := ""
	baseDomain := ""
	if parsed != nil {
		host = parsed.Hostname()
		baseDomain = extractBaseDomain(host)
	}
	return &JSContentAnalyzer{
		targetURL:  parsed,
		targetHost: host,
		baseDomain: baseDomain,
	}
}

// ExtractAllPaths 从JS内容中提取所有路径
// 完全移植 JSFinder extract_URL + Packer-InfoFinder extract_paths
// jsBaseURL: 这个JS文件自身的URL（用于解析相对路径）
func (a *JSContentAnalyzer) ExtractAllPaths(jsContent string, jsBaseURL string) []string {
	if len(jsContent) == 0 {
		return nil
	}

	pathSet := make(map[string]bool)

	// 用所有12种正则提取原始路径
	for _, pattern := range allPathPatterns {
		matches := pattern.FindAllStringSubmatch(jsContent, -1)
		for _, match := range matches {
			if len(match) < 2 {
				continue
			}
			raw := strings.TrimSpace(match[1])
			if raw == "" || len(raw) > 500 {
				continue
			}

			// 标准化路径（移植 Packer-InfoFinder _normalize_path_candidate）
			normalized := a.normalizePath(raw)
			if normalized == "" {
				continue
			}

			// 噪声过滤（移植 Packer-InfoFinder _is_acceptable_path）
			if a.isNoisePath(normalized) {
				continue
			}

			// 转为绝对URL（移植 JSFinder process_url）
			absoluteURL := a.processURL(jsBaseURL, normalized)
			if absoluteURL == "" {
				continue
			}

			// 域名过滤：只保留同域名的路径
			if a.isFirstParty(absoluteURL) {
				pathSet[absoluteURL] = true
			}
		}
	}

	result := make([]string, 0, len(pathSet))
	for p := range pathSet {
		result = append(result, p)
	}
	return result
}

// processURL 将相对URL转为绝对URL（完全移植 JSFinder process_url）
func (a *JSContentAnalyzer) processURL(baseURLStr string, reURL string) string {
	// 黑名单
	lower := strings.ToLower(reURL)
	for _, prefix := range []string{"javascript:", "data:", "about:", "mailto:", "tel:", "sms:", "blob:"} {
		if strings.HasPrefix(lower, prefix) {
			return ""
		}
	}

	baseURL, err := url.Parse(baseURLStr)
	if err != nil || baseURL.Scheme == "" {
		baseURL = a.targetURL
	}
	if baseURL == nil {
		return ""
	}

	scheme := baseURL.Scheme
	host := baseURL.Host

	// 情况1: //example.com/path
	if strings.HasPrefix(reURL, "//") {
		return scheme + ":" + reURL
	}
	// 情况2: http:// 或 https://
	if strings.HasPrefix(reURL, "http://") || strings.HasPrefix(reURL, "https://") {
		return reURL
	}
	// 情况3: /path（绝对路径）
	if strings.HasPrefix(reURL, "/") {
		return scheme + "://" + host + reURL
	}
	// 情况4: ../path
	if strings.HasPrefix(reURL, "../") {
		// 简化处理：去掉 ../ 前缀，拼接到host
		cleaned := reURL
		for strings.HasPrefix(cleaned, "../") {
			cleaned = strings.TrimPrefix(cleaned, "../")
		}
		return scheme + "://" + host + "/" + cleaned
	}
	// 情况5: ./path
	if strings.HasPrefix(reURL, "./") {
		trimmed := strings.TrimPrefix(reURL, "./")
		// 基于baseURL的目录拼接
		basePath := baseURL.Path
		if idx := strings.LastIndex(basePath, "/"); idx >= 0 {
			return scheme + "://" + host + basePath[:idx+1] + trimmed
		}
		return scheme + "://" + host + "/" + trimmed
	}
	// 情况6: 纯相对路径 api/xxx
	return scheme + "://" + host + "/" + reURL
}

// normalizePath 标准化路径（移植 Packer-InfoFinder _normalize_path_candidate）
func (a *JSContentAnalyzer) normalizePath(raw string) string {
	p := strings.TrimSpace(raw)
	p = strings.Trim(p, `"'` + "`")
	// JS转义
	p = strings.ReplaceAll(p, "\\/", "/")
	// 去掉尾部的 ),; 等
	p = strings.TrimRight(p, "),;")
	// 模板变量 ${xxx} 替换为空
	reTemplate := regexp.MustCompile(`\$\{[^}]*\}`)
	p = reTemplate.ReplaceAllString(p, "")
	// 连续斜杠合并
	for strings.Contains(p, "//") && !strings.HasPrefix(p, "http") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if p == "" || p == "/" {
		return ""
	}
	return p
}

// Packer-InfoFinder 噪声正则（预编译）
var analyzerNoisePatterns = []*regexp.Regexp{
	regexp.MustCompile(`^\+`),
	regexp.MustCompile(`^\$?\{`),
	regexp.MustCompile(`^#`),
	regexp.MustCompile(`^\?$`),
	regexp.MustCompile(`^[A-Za-z]:\\`),
	regexp.MustCompile(`\s`),
	regexp.MustCompile(`^\d+(?:\.\d+)*$`),
	regexp.MustCompile(`^/\*`),
	regexp.MustCompile(`^/[a-zA-Z]$`),
	regexp.MustCompile(`(?:\(\?:|\(\?!|\(\?=)`),
	regexp.MustCompile(`[<>{}|` + "`" + `\\\[\]()*]`),
	regexp.MustCompile(`(?i)\b(?:undefined|null)\b`),
	regexp.MustCompile(`(?i)_ngcontent`),
}

// MIME前缀（噪声）
var mimeNoisePrefixes = []string{
	"application/", "text/", "image/", "audio/", "video/",
	"font/", "multipart/", "message/",
}

// isNoisePath 判断路径是否为噪声
func (a *JSContentAnalyzer) isNoisePath(path string) bool {
	if len(path) < 2 || len(path) > 500 {
		return true
	}
	lower := strings.ToLower(path)
	for _, prefix := range mimeNoisePrefixes {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	for _, re := range analyzerNoisePatterns {
		if re.MatchString(path) {
			return true
		}
	}
	// 纯静态资源（图片、字体、样式）
	staticExts := []string{".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
		".css", ".map", ".eot", ".ttf", ".woff", ".woff2",
		".mp3", ".mp4", ".avi", ".mov", ".pdf", ".zip", ".rar"}
	for _, ext := range staticExts {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

// isFirstParty 判断URL是否为同域名（移植 JSFinder 域名过滤）
func (a *JSContentAnalyzer) isFirstParty(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	// 空域名（相对路径转换后不应该出现，但保险起见）
	if host == "" {
		return true
	}
	// 完全匹配
	if host == a.targetHost {
		return true
	}
	// 子域名匹配
	if a.baseDomain != "" {
		if host == a.baseDomain || strings.HasSuffix(host, "."+a.baseDomain) {
			return true
		}
	}
	return false
}

// ExtractPathsOnly 只返回路径部分（不含域名），用于文件泄漏扫描
func (a *JSContentAnalyzer) ExtractPathsOnly(jsContent string, jsBaseURL string) []string {
	allURLs := a.ExtractAllPaths(jsContent, jsBaseURL)
	pathSet := make(map[string]bool)
	for _, u := range allURLs {
		parsed, err := url.Parse(u)
		if err != nil {
			continue
		}
		p := parsed.Path
		if parsed.RawQuery != "" {
			p += "?" + parsed.RawQuery
		}
		if p != "" && p != "/" {
			pathSet[p] = true
		}
	}
	result := make([]string, 0, len(pathSet))
	for p := range pathSet {
		result = append(result, p)
	}
	return result
}
