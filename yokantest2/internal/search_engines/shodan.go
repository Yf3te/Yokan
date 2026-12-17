package search_engines

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"yokantest2/internal/utils"
)

// Shodan搜索结果
type ShodanResult struct {
	Domain    string   `json:"domain"`
	IP        string   `json:"ip"`
	Port      int      `json:"port"`
	Protocol  string   `json:"protocol"`
	Title     string   `json:"title"`
	Server    string   `json:"server"`
	City      string   `json:"city"`
	Country   string   `json:"country"`
	LastSeen  string   `json:"last_seen"`
	Hostnames []string `json:"hostnames"`
	Org       string   `json:"org"`
	OS        string   `json:"os"`
	Product   string   `json:"product"`
	Version   string   `json:"version"`
	Data      string   `json:"data"`
	Timestamp string   `json:"timestamp"`
}

// Shodan搜索响应
type ShodanResponse struct {
	Matches []ShodanResult `json:"matches"`
	Total   int            `json:"total"`
}

// Shodan搜索参数
type ShodanParams struct {
	Query  string `json:"query"`
	APIKey string `json:"api_key"`
	Limit  int    `json:"limit"`
}

// Shodan搜索
func ShodanSearch(params ShodanParams) ([]ShodanResult, error) {
	// Shodan API URL
	apiURL := "https://api.shodan.io/shodan/host/search"

	// 构建请求参数
	queryParams := url.Values{}
	queryParams.Set("key", params.APIKey)
	queryParams.Set("query", params.Query)
	queryParams.Set("limit", fmt.Sprintf("%d", params.Limit))

	// 发送请求
	client, err := utils.CreateManagedHTTPClient(30*time.Second, utils.ManagedTransportOptions{
		TrafficClass: utils.ProxyClassThirdPartyAPI,
	})
	if err != nil {
		return nil, fmt.Errorf("Shodan代理配置无效: %v", err)
	}
	requestURL := apiURL + "?" + queryParams.Encode()

	// 调试信息（隐藏敏感信息）
	debugURL := requestURL
	if params.APIKey != "" {
		debugURL = strings.Replace(debugURL, params.APIKey, "***", -1)
	}
	fmt.Printf("🌐 Shodan请求URL: %s\n", debugURL)

	resp, err := client.Get(requestURL)
	if err != nil {
		return nil, fmt.Errorf("网络请求失败: %v", err)
	}
	defer resp.Body.Close()

	// 检查HTTP状态码
	if resp.StatusCode != 200 {
		if resp.StatusCode == 401 {
			return nil, fmt.Errorf("Shodan API密钥无效，请检查API Key配置")
		} else if resp.StatusCode == 403 {
			return nil, fmt.Errorf("Shodan API访问被拒绝，请检查账户权限或配额")
		}
		return nil, fmt.Errorf("Shodan API HTTP错误 (%d)，请稍后重试", resp.StatusCode)
	}

	// 解析响应
	var shodanResp ShodanResponse
	if err := json.NewDecoder(resp.Body).Decode(&shodanResp); err != nil {
		return nil, fmt.Errorf("解析响应失败: %v", err)
	}

	fmt.Printf("🔍 Shodan API响应详情: total=%d, matches=%d\n", shodanResp.Total, len(shodanResp.Matches))

	if len(shodanResp.Matches) == 0 {
		return nil, fmt.Errorf("未找到匹配的搜索结果，请尝试其他查询条件")
	}

	// 在解析 matches 时，补充字段映射（如有原始数据则填充，否则留空）

	return shodanResp.Matches, nil
}
