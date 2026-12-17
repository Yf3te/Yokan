package icp

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// BeianxClient beianx.cn网站ICP查询客户端
type BeianxClient struct {
	httpClient *http.Client
	baseURL    string
}

// BeianxSearchResult beianx查询结果
type BeianxSearchResult struct {
	Company string   `json:"company"`
	Domains []string `json:"domains"`
	Total   int      `json:"total"`
}

// BeianxRecord beianx单条记录
type BeianxRecord struct {
	UnitName   string `json:"unitName"`   // 单位名称
	ICPNum     string `json:"icpNum"`     // 备案号
	Domain     string `json:"domain"`     // 域名
	UnitType   string `json:"unitType"`   // 单位性质
	VerifyTime string `json:"verifyTime"` // 审核时间
}

// NewBeianxClient 创建新的 beianx 客户端
func NewBeianxClient() *BeianxClient {
	client, err := newManagedICPHTTPClient(30*time.Second, nil)
	if err != nil {
		client = newFailingICPHTTPClient(30*time.Second, err)
	}
	return &BeianxClient{
		httpClient: client,
		baseURL:    "https://www.beianx.cn",
	}
}

// QueryByCompany 通过公司名称查询备案信息
func (c *BeianxClient) QueryByCompany(company string) (*BeianxSearchResult, error) {
	// 尝试直接访问搜索页面
	searchURL := fmt.Sprintf("%s/search/%s", c.baseURL, url.QueryEscape(company))

	fmt.Printf("🔍 [Beianx] 尝试查询公司: %s\n", company)
	fmt.Printf("🔍 [Beianx] 请求URL: %s\n", searchURL)

	req, err := http.NewRequest("GET", searchURL, nil)
	if err != nil {
		return nil, fmt.Errorf("创建请求失败: %v", err)
	}

	// 设置请求头模拟浏览器
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.8,en-US;q=0.5,en;q=0.3")
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	req.Header.Set("DNT", "1")
	req.Header.Set("Connection", "keep-alive")
	req.Header.Set("Upgrade-Insecure-Requests", "1")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("发送请求失败: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %v", err)
	}

	fmt.Printf("🔍 [Beianx] HTTP状态码: %d\n", resp.StatusCode)
	fmt.Printf("🔍 [Beianx] 响应内容长度: %d\n", len(body))

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP错误: %d", resp.StatusCode)
	}

	// 解析HTML页面，提取备案信息
	// 这里我们需要解析HTML来提取备案数据
	domains := c.parseDomainsFromHTML(string(body))

	result := &BeianxSearchResult{
		Company: company,
		Domains: domains,
		Total:   len(domains),
	}

	fmt.Printf("✅ [Beianx] 查询成功，找到 %d 个域名\n", len(domains))

	return result, nil
}

// parseDomainsFromHTML 从HTML页面解析域名信息
func (c *BeianxClient) parseDomainsFromHTML(html string) []string {
	var domains []string

	// 简单的HTML解析，寻找域名相关的内容
	// 这里可能需要更复杂的HTML解析，暂时使用简单的字符串匹配
	lines := strings.Split(html, "\n")

	for _, line := range lines {
		// 寻找包含域名的行
		if strings.Contains(line, ".com") || strings.Contains(line, ".cn") ||
			strings.Contains(line, ".net") || strings.Contains(line, ".org") ||
			strings.Contains(line, ".edu") || strings.Contains(line, ".gov") {

			// 提取域名，这里需要更精确的解析
			// 暂时简单处理
			parts := strings.Fields(line)
			for _, part := range parts {
				if strings.Contains(part, ".") && !strings.Contains(part, "<") && !strings.Contains(part, ">") {
					// 简单验证是否像域名
					if len(part) > 3 && len(part) < 100 {
						clean := strings.TrimSpace(strings.Trim(part, ".,;:\"'()[]{}"))
						if isValidDomain(clean) {
							domains = append(domains, clean)
						}
					}
				}
			}
		}
	}

	// 去重
	domains = removeDuplicates(domains)

	return domains
}

// isValidDomain 简单验证域名格式
func isValidDomain(domain string) bool {
	if len(domain) == 0 || strings.Contains(domain, " ") {
		return false
	}

	// 基本的域名格式检查
	parts := strings.Split(domain, ".")
	if len(parts) < 2 {
		return false
	}

	// 检查顶级域名
	tld := parts[len(parts)-1]
	validTLDs := []string{"com", "cn", "net", "org", "edu", "gov", "mil", "int", "co", "info", "biz"}

	for _, validTLD := range validTLDs {
		if tld == validTLD {
			return true
		}
	}

	return false
}

// removeDuplicates 去除重复域名
func removeDuplicates(domains []string) []string {
	seen := make(map[string]bool)
	var result []string

	for _, domain := range domains {
		if !seen[domain] {
			seen[domain] = true
			result = append(result, domain)
		}
	}

	return result
}

// ConvertToICPInfo 转换为通用ICP信息格式
func (c *BeianxClient) ConvertToICPInfo(result *BeianxSearchResult) []ICPInfo {
	var icpInfos []ICPInfo

	for i, domain := range result.Domains {
		icpInfo := ICPInfo{
			CompanyName:    result.Company,
			CompanyType:    "企业",                          // 默认类型
			ICPNum:         fmt.Sprintf("beianx-%d", i+1), // 模拟备案号
			Domain:         domain,
			MainDomain:     domain,
			VerifyTime:     time.Now().Format("2006-01-02"), // 当前时间
			RelatedDomains: []string{domain},
		}

		icpInfos = append(icpInfos, icpInfo)
	}

	return icpInfos
}
