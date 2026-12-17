package subdomain

import (
	"strings"
)

// extractSubdomain 从URL或域名中提取子域名
func extractSubdomain(urlOrHost, resultDomain, targetDomain string) string {
	// 清理URL，提取域名部分
	domain := strings.TrimSpace(urlOrHost)
	domain = strings.TrimPrefix(domain, "http://")
	domain = strings.TrimPrefix(domain, "https://")

	// 移除端口号
	if idx := strings.Index(domain, ":"); idx > 0 {
		domain = domain[:idx]
	}

	// 移除路径
	if idx := strings.Index(domain, "/"); idx > 0 {
		domain = domain[:idx]
	}

	domain = strings.ToLower(domain)

	// 如果有resultDomain，优先使用
	if resultDomain != "" {
		resultDomain = strings.ToLower(resultDomain)
		return resultDomain
	}

	// 如果指定了targetDomain，检查是否是其子域名
	if targetDomain != "" {
		targetDomain = strings.ToLower(targetDomain)
		if !strings.HasSuffix(domain, "."+targetDomain) && domain != targetDomain {
			return ""
		}
	}

	return domain
}

// min 返回两个整数中的较小值
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
