package assets

import (
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// TargetType 目标类型枚举
type TargetType string

const (
	TargetTypeIP      TargetType = "ip"
	TargetTypeDomain  TargetType = "domain"
	TargetTypeURL     TargetType = "url"
	TargetTypeCompany TargetType = "company"
	TargetTypeUnknown TargetType = "unknown"
)

// TargetInfo 目标信息
type TargetInfo struct {
	Original string     `json:"original"` // 原始输入
	Type     TargetType `json:"type"`     // 目标类型
	Value    string     `json:"value"`    // 规范化后的值
	Domain   string     `json:"domain"`   // 域名（如果适用）
	IP       string     `json:"ip"`       // IP地址（如果适用）
	Port     int        `json:"port"`     // 端口（如果适用）
	Protocol string     `json:"protocol"` // 协议（如果适用）
}

// TargetClassifier 目标分类器
type TargetClassifier struct{}

// NewTargetClassifier 创建目标分类器
func NewTargetClassifier() *TargetClassifier {
	return &TargetClassifier{}
}

// ClassifyTarget 分类目标
func (tc *TargetClassifier) ClassifyTarget(input string) *TargetInfo {
	input = strings.TrimSpace(input)

	targetInfo := &TargetInfo{
		Original: input,
		Value:    input,
	}

	// 1. 检查是否为IP地址（包括带端口的IP）
	if tc.isIP(input) {
		targetInfo.Type = TargetTypeIP
		targetInfo.IP = input
		return targetInfo
	}

	// 2. 检查是否为IP:PORT格式
	if tc.isIPWithPort(input) {
		parts := strings.Split(input, ":")
		targetInfo.Type = TargetTypeIP
		targetInfo.IP = parts[0]
		if len(parts) > 1 {
			if port := tc.parsePort(parts[1]); port > 0 {
				targetInfo.Port = port
			}
		}
		return targetInfo
	}

	// 3. 检查是否为URL，去除协议后重新分类
	if tc.isURL(input) {
		if parsed, err := url.Parse(input); err == nil {
			hostname := parsed.Hostname()
			port := parsed.Port()

			// 去除协议后，根据hostname重新分类
			if tc.isIP(hostname) {
				// URL中的主机是IP地址
				targetInfo.Type = TargetTypeIP
				targetInfo.Value = hostname
				targetInfo.IP = hostname
				targetInfo.Protocol = parsed.Scheme
				if port != "" {
					if p := tc.parsePort(port); p > 0 {
						targetInfo.Port = p
					}
				}
			} else if tc.isDomain(hostname) {
				// URL中的主机是域名
				targetInfo.Type = TargetTypeDomain
				targetInfo.Value = hostname
				targetInfo.Domain = hostname
				targetInfo.Protocol = parsed.Scheme
				targetInfo.IP = tc.resolveIP(hostname)
				if port != "" {
					if p := tc.parsePort(port); p > 0 {
						targetInfo.Port = p
					}
				}
			} else {
				// 无法识别的URL格式，保持原URL类型
				targetInfo.Type = TargetTypeURL
				targetInfo.Protocol = parsed.Scheme
				targetInfo.Domain = hostname
				if port != "" {
					if p := tc.parsePort(port); p > 0 {
						targetInfo.Port = p
					}
				}
			}
		}
		return targetInfo
	}

	// 4. 检查是否为域名
	if tc.isDomain(input) {
		targetInfo.Type = TargetTypeDomain
		targetInfo.Domain = input
		targetInfo.IP = tc.resolveIP(input)
		return targetInfo
	}

	// 5. 检查是否为域名:端口格式
	if tc.isDomainWithPort(input) {
		parts := strings.Split(input, ":")
		if len(parts) == 2 && tc.isDomain(parts[0]) {
			targetInfo.Type = TargetTypeDomain
			targetInfo.Domain = parts[0]
			targetInfo.IP = tc.resolveIP(parts[0])
			if port := tc.parsePort(parts[1]); port > 0 {
				targetInfo.Port = port
			}
		}
		return targetInfo
	}

	// 6. 其他情况视为公司名
	if tc.isCompanyName(input) {
		targetInfo.Type = TargetTypeCompany
		return targetInfo
	}

	// 7. 无法识别的类型
	targetInfo.Type = TargetTypeUnknown
	return targetInfo
}

// isIP 检查是否为有效的IP地址
func (tc *TargetClassifier) isIP(input string) bool {
	ip := net.ParseIP(input)
	return ip != nil
}

// isIPWithPort 检查是否为IP:PORT格式
func (tc *TargetClassifier) isIPWithPort(input string) bool {
	parts := strings.Split(input, ":")
	if len(parts) != 2 {
		return false
	}
	return tc.isIP(parts[0]) && tc.isValidPort(parts[1])
}

// isURL 检查是否为URL格式
func (tc *TargetClassifier) isURL(input string) bool {
	// 检查是否以协议开头
	if strings.HasPrefix(input, "http://") || strings.HasPrefix(input, "https://") ||
		strings.HasPrefix(input, "ftp://") || strings.HasPrefix(input, "ftps://") {
		if _, err := url.Parse(input); err == nil {
			return true
		}
	}
	return false
}

// isDomain 检查是否为有效域名
func (tc *TargetClassifier) isDomain(input string) bool {
	// 域名正则表达式
	domainRegex := regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*$`)

	// 基本格式检查
	if !domainRegex.MatchString(input) {
		return false
	}

	// 必须包含至少一个点
	if !strings.Contains(input, ".") {
		return false
	}

	// 长度检查
	if len(input) > 253 {
		return false
	}

	// 检查各个部分的长度
	parts := strings.Split(input, ".")
	for _, part := range parts {
		if len(part) == 0 || len(part) > 63 {
			return false
		}
	}

	return true
}

// isDomainWithPort 检查是否为域名:端口格式
func (tc *TargetClassifier) isDomainWithPort(input string) bool {
	parts := strings.Split(input, ":")
	if len(parts) != 2 {
		return false
	}
	return tc.isDomain(parts[0]) && tc.isValidPort(parts[1])
}

// isCompanyName 检查是否为公司名
func (tc *TargetClassifier) isCompanyName(input string) bool {
	// 中文字符检查
	chineseRegex := regexp.MustCompile(`[\p{Han}]`)
	if chineseRegex.MatchString(input) {
		return true
	}

	// 常见公司名关键词
	companyKeywords := []string{
		"公司", "有限公司", "股份有限公司", "集团", "Corp", "Corporation",
		"Inc", "LLC", "Ltd", "Limited", "Co", "Company", "Group",
		"科技", "网络", "信息", "软件", "系统", "技术",
	}

	inputLower := strings.ToLower(input)
	for _, keyword := range companyKeywords {
		if strings.Contains(inputLower, strings.ToLower(keyword)) {
			return true
		}
	}

	// 如果包含空格且没有特殊字符，可能是公司名
	if strings.Contains(input, " ") && !strings.ContainsAny(input, ".:/") {
		return true
	}

	return false
}

// isValidPort 检查是否为有效端口
func (tc *TargetClassifier) isValidPort(port string) bool {
	if p := tc.parsePort(port); p > 0 && p <= 65535 {
		return true
	}
	return false
}

// parsePort 解析端口号
func (tc *TargetClassifier) parsePort(port string) int {
	if p, err := strconv.Atoi(port); err == nil {
		return p
	}
	return 0
}

// resolveIP 解析域名到IP（简单实现，后续可以优化）
func (tc *TargetClassifier) resolveIP(domain string) string {
	if ips, err := net.LookupIP(domain); err == nil && len(ips) > 0 {
		for _, ip := range ips {
			if ip.To4() != nil { // 优先返回IPv4地址
				return ip.String()
			}
		}
		return ips[0].String() // 如果没有IPv4，返回第一个IP
	}
	return ""
}

// BatchClassifyTargets 批量分类目标
func (tc *TargetClassifier) BatchClassifyTargets(inputs []string) []*TargetInfo {
	var results []*TargetInfo

	for _, input := range inputs {
		if strings.TrimSpace(input) != "" {
			result := tc.ClassifyTarget(input)
			results = append(results, result)
		}
	}

	return results
}

// GroupByType 按类型分组目标
func (tc *TargetClassifier) GroupByType(targets []*TargetInfo) map[TargetType][]*TargetInfo {
	groups := make(map[TargetType][]*TargetInfo)

	for _, target := range targets {
		if groups[target.Type] == nil {
			groups[target.Type] = make([]*TargetInfo, 0)
		}
		groups[target.Type] = append(groups[target.Type], target)
	}

	return groups
}
