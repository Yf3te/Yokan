package services

import (
	"regexp"
	"strings"
)

// 🔥 JSFinder增强正则模式（借鉴LinkFinder的精确匹配）
// 这是对现有路径提取的补充，不是替代
var jsFinderPatterns = []*regexp.Regexp{
	// 🔥 完整URL（带协议或//开头）
	regexp.MustCompile(`(?:"|')(((?:[a-zA-Z]{1,10}://|//)[^"'/]{1,}\.[a-zA-Z]{2,}[^"']{0,}))(?:"|')`),

	// 🔥 相对路径（/、../、./开头）
	regexp.MustCompile(`(?:"|')((?:/|\.\./|\./)[^"'><,;| *()(%%$^/\\\[\]][^"'><,;|()]{1,})(?:"|')`),

	// 🔥 带扩展名的相对端点
	regexp.MustCompile(`(?:"|')([a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/]{1,}\.(?:[a-zA-Z]{1,4}|action)(?:[\?|/][^"|']{0,}|))(?:"|')`),

	// 🔥 文件名（带常见扩展名）
	regexp.MustCompile(`(?:"|')([a-zA-Z0-9_\-]{1,}\.(?:php|asp|aspx|jsp|json|action|html|js|txt|xml)(?:\?[^"|']{0,}|))(?:"|')`),
}

// ExtractURLsWithJSFinderPattern 使用JSFinder的正则模式提取URL（作为现有方法的补充）
// 🔥 这个函数可以在scanCrawler中调用，作为额外的路径发现手段
func ExtractURLsWithJSFinderPattern(content string) []string {
	if content == "" {
		return nil
	}

	urlSet := make(map[string]bool)

	for _, pattern := range jsFinderPatterns {
		matches := pattern.FindAllStringSubmatch(content, -1)
		for _, match := range matches {
			if len(match) > 1 {
				url := strings.TrimSpace(match[1])
				// 过滤掉明显无效的URL
				if url != "" &&
					!strings.HasPrefix(url, "javascript:") &&
					!strings.HasPrefix(url, "data:") &&
					!strings.HasPrefix(url, "mailto:") &&
					len(url) < 500 { // 避免超长URL
					urlSet[url] = true
				}
			}
		}
	}

	// 转换为切片
	urls := make([]string, 0, len(urlSet))
	for url := range urlSet {
		urls = append(urls, url)
	}

	return urls
}

// 🔥 子域名提取（借鉴JSFinder的find_subdomain逻辑）
// 从URL列表中提取所有子域名
func ExtractSubdomains(urls []string, mainDomain string) []string {
	if len(urls) == 0 || mainDomain == "" {
		return nil
	}

	// 提取主域名（如 example.com）
	mainDomainParts := strings.Split(mainDomain, ".")
	var rootDomain string
	if len(mainDomainParts) >= 2 {
		rootDomain = mainDomainParts[len(mainDomainParts)-2] + "." + mainDomainParts[len(mainDomainParts)-1]
	} else {
		rootDomain = mainDomain
	}

	subdomainSet := make(map[string]bool)

	for _, urlStr := range urls {
		// 提取域名部分
		urlStr = strings.TrimSpace(urlStr)
		if urlStr == "" {
			continue
		}

		// 移除协议
		urlStr = strings.TrimPrefix(urlStr, "http://")
		urlStr = strings.TrimPrefix(urlStr, "https://")
		urlStr = strings.TrimPrefix(urlStr, "//")

		// 提取域名（去掉路径）
		parts := strings.Split(urlStr, "/")
		if len(parts) == 0 {
			continue
		}
		domain := parts[0]

		// 去掉端口
		if idx := strings.Index(domain, ":"); idx > 0 {
			domain = domain[:idx]
		}

		// 检查是否包含根域名
		if domain != "" && strings.Contains(domain, rootDomain) {
			subdomainSet[domain] = true
		}
	}

	// 转换为切片并排序
	subdomains := make([]string, 0, len(subdomainSet))
	for subdomain := range subdomainSet {
		subdomains = append(subdomains, subdomain)
	}

	return subdomains
}
